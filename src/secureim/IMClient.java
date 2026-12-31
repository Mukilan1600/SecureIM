package secureim;

import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.nio.file.Path;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;

/**
 * Interactive SecureIM client implementing:
 *   - Server mutual RSA+DH login (Protocol 4)
 *   - Direct peer-to-peer RSA+DH handshake (Protocol 5)
 *   - Protected direct chat (Protocol 6) & clean termination (Protocol 7)
 *   - Moving-Target Defense port migration: manual, risk-responsive, and scheduled (Protocol 8)
 */
public class IMClient {
    public enum State { DISCONNECTED, AVAILABLE, PENDING, ESTABLISHING, CHATTING, MIGRATING }

    private record Approval(String sid, String peer, String role, String host, int port) {}

    private static final class Migration {
        final int num, newPort;
        final ServerSocket newListener;
        final CountDownLatch done = new CountDownLatch(1);
        volatile boolean ok;
        volatile ScheduledFuture<?> timer;
        Migration(int num, int newPort, ServerSocket ss) { this.num = num; this.newPort = newPort; this.newListener = ss; }
    }

    private final String user, srvHost, listenHost;
    private final int srvPort, poolStart, poolEnd;
    private final long scheduleSec;
    private volatile boolean debugWire;
    private final boolean debug;
    private final PrivateKey myKey;
    private final PublicKey serverPub;
    private final Map<String, PublicKey> userPubs;

    private final ExecutorService pool = Executors.newCachedThreadPool();
    private final ScheduledExecutorService sched = Executors.newScheduledThreadPool(2);
    private final Semaphore candPermits = new Semaphore(8);
    private final Object lock = new Object();

    private volatile State state = State.DISCONNECTED;
    private Channel srvCh, chatCh;
    private String pendingInvId, chatSid, chatPeer, peerHost;
    private Approval approval;
    private boolean isResponder;
    private int activePort = -1, moveNum = 0;
    private ServerSocket activeListener;
    private Migration pendingMove;
    private ScheduledFuture<?> schedMove;
    private final Queue<String> outQueue = new ArrayDeque<>();

    // Sliding-window MTD risk metrics (unexpected connections & invalid handshakes)
    private final Deque<Long> unexpectedTimes = new ArrayDeque<>(), invalidHsTimes = new ArrayDeque<>();
    private long lastMoveAttemptMs = 0;

    public IMClient(String user, String srvHost, int srvPort, String listenHost,
                    Path keysDir, int poolStart, int poolEnd, long scheduleSec, boolean debugWire, boolean debug) throws IOException {
        this.user = user; this.srvHost = srvHost; this.srvPort = srvPort; this.listenHost = listenHost;
        this.poolStart = poolStart; this.poolEnd = poolEnd; this.scheduleSec = scheduleSec;
        this.debugWire = debugWire; this.debug = debug;
        this.myKey = NetSec.loadPrivateKey(keysDir, user);
        this.serverPub = NetSec.loadPublicKey(keysDir.resolve("public").resolve("server.pub"));
        this.userPubs = NetSec.loadUserDirectory(keysDir);
    }

    /** Protocol 4: Connect and authenticate to server. */
    public void connect() throws IOException {
        Socket s = new Socket(srvHost, srvPort);
        s.setSoTimeout(NetSec.HANDSHAKE_TIMEOUT);
        DataInputStream in = new DataInputStream(s.getInputStream());
        DataOutputStream out = new DataOutputStream(s.getOutputStream());
        try {
            byte[] nc = NetSec.randBytes(16);
            BigInteger a = NetSec.dhPrivate(), x = NetSec.dhPublic(a);
            NetSec.writeFrame(out, NetSec.encode(NetSec.VERSION, NetSec.GROUP_ID, user, nc, x));

            byte[] raw2 = NetSec.readFrame(in);
            if (raw2 == null) throw new IOException("Server closed connection");
            List<byte[]> m2 = NetSec.decode(raw2);
            String cid = NetSec.str(m2.get(0)); byte[] ns = m2.get(1);
            BigInteger y = NetSec.bigInt(m2.get(2)); byte[] sigS = m2.get(3);
            if (ns.length != 16 || !NetSec.isValidDh(y)) throw new IOException("Invalid server DH/nonce");

            byte[] t = NetSec.encode("CS-HANDSHAKE", NetSec.VERSION, NetSec.GROUP_ID, user, NetSec.SERVER_ID, cid, nc, ns, x, y);
            if (!NetSec.rsaVerify(serverPub, "SERVER-PROOF", t, sigS)) throw new IOException("Bad server signature");

            byte[] sigC = NetSec.rsaSign(myKey, "CLIENT-PROOF", t);
            byte[] key = NetSec.deriveKey(y, a, t);
            byte[] fc = NetSec.hmac(key, NetSec.encode("CLIENT-FINISHED", t, sigS, sigC));
            NetSec.writeFrame(out, NetSec.encode(cid, sigC, fc));

            byte[] raw4 = NetSec.readFrame(in);
            if (raw4 == null) { NetSec.wipe(key); throw new IOException("Server rejected auth"); }
            List<byte[]> m4 = NetSec.decode(raw4);
            byte[] fsExp = NetSec.hmac(key, NetSec.encode("SERVER-FINISHED", t, sigS, sigC));
            if (!cid.equals(NetSec.str(m4.get(0))) || !NetSec.eq(fsExp, m4.get(1))) {
                NetSec.wipe(key); throw new IOException("Bad server confirmation tag");
            }
            s.setSoTimeout(0);
            srvCh = new Channel(s, in, out, cid, key, "C2S", "S2C", debugWire);
            NetSec.wipe(key);
            state = State.AVAILABLE;
            info("Authenticated (CID=" + cid + "). State: AVAILABLE");
            pool.submit(this::serverLoop);
        } catch (IOException e) { closeQuiet(s); throw e; }
    }

    // ---- Actions ----

    public void requestList() throws IOException { srvCh.send("LIST_REQ", NetSec.encode()); }

    public void requestChat(String target) throws IOException {
        synchronized (lock) {
            if (state != State.AVAILABLE) { info("Not available (" + state + ")"); return; }
            state = State.PENDING;
        }
        srvCh.send("CHAT_REQ", NetSec.encode(target));
        info("Requested chat with " + target + "...");
    }

    public void acceptInvite() throws IOException {
        String id;
        synchronized (lock) {
            if (pendingInvId == null) { info("No pending invite."); return; }
            id = pendingInvId; pendingInvId = null;
        }
        ServerSocket ss;
        try { ss = bindRandomPort(-1); }
        catch (IOException e) {
            srvCh.send("CHAT_DECLINE", NetSec.encode(id));
            synchronized (lock) { if (state == State.PENDING) state = State.AVAILABLE; }
            return;
        }
        int port = ss.getLocalPort();
        synchronized (lock) {
            activeListener = ss; activePort = port; isResponder = true;
            state = State.ESTABLISHING; approval = null;
        }
        info("Listening on " + listenHost + ":" + port + "; accepting invite " + id);
        pool.submit(() -> acceptLoop(ss));
        srvCh.send("CHAT_ACCEPT", NetSec.encode(id, port));
    }

    public void declineInvite() throws IOException {
        String id;
        synchronized (lock) {
            if (pendingInvId == null) { info("No pending invite."); return; }
            id = pendingInvId; pendingInvId = null; state = State.AVAILABLE;
        }
        srvCh.send("CHAT_DECLINE", NetSec.encode(id));
        info("Declined invite. State: AVAILABLE");
    }

    public void sendChat(String text) throws IOException {
        Channel ch;
        synchronized (lock) {
            if (state == State.MIGRATING) {
                if (outQueue.size() < 64) outQueue.add(text);
                info("[MTD] Queued message during handover.");
                return;
            }
            if (state != State.CHATTING || chatCh == null) { info("Not in a chat."); return; }
            ch = chatCh;
        }
        ch.send("CHAT_MSG", NetSec.encode(text));
    }

    public void endChat() {
        Channel ch; String sid;
        synchronized (lock) { ch = chatCh; sid = chatSid; }
        if (ch != null && sid != null) {
            try { ch.send("CHAT_END", NetSec.encode(sid)); } catch (IOException ignored) {}
        }
        teardown("Ended locally", true);
    }

    public boolean triggerMigration(String reason, boolean force) {
        Channel ch; int oldPort, mNum; ServerSocket newSs; Migration m;
        synchronized (lock) {
            if (state != State.CHATTING || chatCh == null || pendingMove != null) {
                if (force) info("[MTD] Cannot migrate right now (state=" + state + ").");
                return false;
            }
            if (!force && !isResponder) return false;
            long now = System.currentTimeMillis();
            if (!force && lastMoveAttemptMs > 0 && (now - lastMoveAttemptMs) < NetSec.COOLDOWN_MS) {
                long remSec = (NetSec.COOLDOWN_MS - (now - lastMoveAttemptMs) + 999) / 1000;
                unexpectedTimes.clear(); invalidHsTimes.clear();
                info("[MTD] Migration suppressed (" + reason + "; " + remSec + "s cooldown remaining - use /migrate to force).");
                return false;
            }
            lastMoveAttemptMs = now;
            oldPort = isResponder ? activePort : -1;
            try { newSs = bindRandomPort(oldPort); }
            catch (IOException e) {
                if (force) info("[MTD] Migration failed: " + e.getMessage());
                return false;
            }
            mNum = ++moveNum;
            state = State.MIGRATING;
            m = pendingMove = new Migration(mNum, newSs.getLocalPort(), newSs);
            ch = chatCh;
        }
        String fromDesc = oldPort > 0 ? "port " + oldPort : "peer port " + activePort;
        info("[MTD] Migration #" + mNum + " (" + reason + "): " + fromDesc + " -> local port " + m.newPort);
        m.timer = sched.schedule(() -> { if (!m.ok) failMigration("Migration timeout"); }, NetSec.MIGRATE_TIMEOUT, TimeUnit.MILLISECONDS);
        pool.submit(() -> candidateLoop(m));
        try { ch.send("MOVE", NetSec.encode(mNum, m.newPort)); return true; }
        catch (IOException e) { failMigration("MOVE send failed"); return false; }
    }

    public void printStatus() {
        synchronized (lock) {
            long now = System.currentTimeMillis();
            while (!unexpectedTimes.isEmpty() && (now - unexpectedTimes.peekFirst()) > NetSec.RISK_WINDOW_MS) unexpectedTimes.removeFirst();
            while (!invalidHsTimes.isEmpty() && (now - invalidHsTimes.peekFirst()) > NetSec.RISK_WINDOW_MS) invalidHsTimes.removeFirst();
            info("State=" + state + (chatSid != null ? " | SID=" + chatSid + " | peer=" + chatPeer
                + " | port=" + activePort + " | moves=" + moveNum : "")
                + (chatCh != null ? " | seq(send/recv)=" + chatCh.sendSeq() + "/" + chatCh.recvSeq() : "")
                + (isResponder && chatSid != null ? " | risk5s(conn=" + unexpectedTimes.size() + "/" + NetSec.UNEXPECTED_LIMIT
                    + ", badHS=" + invalidHsTimes.size() + "/" + NetSec.INVALID_HS_LIMIT + ")" : ""));
        }
    }

    public void toggleWire() {
        debugWire = !debugWire;
        if (srvCh != null) srvCh.toggleDebugWire();
        if (chatCh != null) chatCh.toggleDebugWire();
        info("Wire hex logging: " + (debugWire ? "ON" : "OFF"));
    }

    public void disconnect() {
        teardown("Disconnecting", true);
        if (srvCh != null && !srvCh.isClosed()) {
            try { srvCh.send("LOGOUT", NetSec.encode()); } catch (IOException ignored) {}
            srvCh.close();
        }
        state = State.DISCONNECTED;
        sched.shutdownNow();
        pool.shutdownNow();
    }

    // ---- Server Reader ----

    private void serverLoop() {
        try {
            while (srvCh != null && !srvCh.isClosed()) {
                Channel.Frame f = srvCh.receive();
                if (f == null) break;
                List<byte[]> p = NetSec.decode(f.payload());
                switch (f.type()) {
                    case "LIST_RESP" -> {
                        List<String> list = new ArrayList<>();
                        for (byte[] b : p) list.add(NetSec.str(b));
                        info("Available users: " + (list.isEmpty() ? "(none)" : String.join(", ", list)));
                    }
                    case "CHAT_INVITE" -> {
                        synchronized (lock) { pendingInvId = NetSec.str(p.get(0)); state = State.PENDING; }
                        info("[INVITE] Chat request from '" + NetSec.str(p.get(1)) + "'. Type /accept or /decline.");
                    }
                    case "CHAT_APPROVAL" -> {
                        Approval a = new Approval(NetSec.str(p.get(0)), NetSec.str(p.get(1)),
                            NetSec.str(p.get(2)), NetSec.str(p.get(3)), NetSec.i32(p.get(4)));
                        synchronized (lock) {
                            approval = a; chatSid = a.sid; chatPeer = a.peer; peerHost = a.host;
                            activePort = a.port; isResponder = "RESPONDER".equals(a.role);
                            state = State.ESTABLISHING; lock.notifyAll();
                        }
                        info("Approved SID=" + a.sid + " with " + a.peer + " (" + a.role + ", " + a.host + ":" + a.port + ")");
                        if ("INITIATOR".equals(a.role)) pool.submit(() -> runInitiatorHandshake(a));
                    }
                    case "CHAT_CLOSED" -> {
                        String id = NetSec.str(p.get(0)), reason = p.size() > 1 ? NetSec.str(p.get(1)) : "Closed";
                        boolean wasInv = false;
                        synchronized (lock) {
                            if (id.equals(pendingInvId) || (state == State.PENDING && pendingInvId == null)) {
                                pendingInvId = null; state = State.AVAILABLE; wasInv = true;
                            }
                        }
                        if (wasInv) info("Invite closed: " + reason);
                        else teardown("Server closed session: " + reason, false);
                    }
                    case "ERROR" -> {
                        synchronized (lock) { if (state == State.PENDING && pendingInvId == null) state = State.AVAILABLE; }
                        info("[SERVER ERROR] " + NetSec.str(p.get(0)));
                    }
                }
            }
        } catch (IOException ignored) {
        } finally {
            teardown("Server connection closed", false);
            state = State.DISCONNECTED;
        }
    }

    // ---- Protocol 5: Direct P2P RSA+DH Handshake ----

    private void runInitiatorHandshake(Approval a) {
        Socket s = null;
        try {
            PublicKey peerPub = userPubs.get(a.peer);
            s = new Socket(a.host, a.port);
            s.setSoTimeout(NetSec.HANDSHAKE_TIMEOUT);
            DataInputStream in = new DataInputStream(s.getInputStream());
            DataOutputStream out = new DataOutputStream(s.getOutputStream());

            byte[] na = NetSec.randBytes(16);
            BigInteger privA = NetSec.dhPrivate(), x = NetSec.dhPublic(privA);
            NetSec.writeFrame(out, NetSec.encode(a.sid, user, a.peer, na, x));
            dbg("[P5-INIT] Msg 1 -> " + a.peer + ": SID=" + a.sid + ", N_A=" + NetSec.toHex(na, 8));

            List<byte[]> m2 = NetSec.decode(Objects.requireNonNull(NetSec.readFrame(in)));
            byte[] nb = m2.get(1); BigInteger y = NetSec.bigInt(m2.get(2)); byte[] sigB = m2.get(3);
            if (!a.sid.equals(NetSec.str(m2.get(0))) || nb.length != 16 || !NetSec.isValidDh(y))
                throw new IOException("Invalid peer handshake params");

            byte[] td = NetSec.encode("CHAT-HANDSHAKE", NetSec.VERSION, NetSec.GROUP_ID, a.sid, user, a.peer, na, nb, x, y);
            if (!NetSec.rsaVerify(peerPub, "RESPONDER-PROOF", td, sigB)) throw new IOException("Bad peer signature");
            dbg("[P5-INIT] Msg 2 <- " + a.peer + ": DH Y valid=OK, RSA RESPONDER-PROOF verified=OK");

            byte[] sigA = NetSec.rsaSign(myKey, "INITIATOR-PROOF", td);
            byte[] key = NetSec.deriveKey(y, privA, td);
            byte[] fa = NetSec.hmac(key, NetSec.encode("INITIATOR-FINISHED", td, sigB, sigA));
            NetSec.writeFrame(out, NetSec.encode(a.sid, sigA, fa));
            dbg("[P5-INIT] Msg 3 -> " + a.peer + ": signed INITIATOR-PROOF, DH key K derived, F_A sent");

            List<byte[]> m4 = NetSec.decode(Objects.requireNonNull(NetSec.readFrame(in)));
            byte[] fbExp = NetSec.hmac(key, NetSec.encode("RESPONDER-FINISHED", td, sigB, sigA));
            if (!a.sid.equals(NetSec.str(m4.get(0))) || !NetSec.eq(fbExp, m4.get(1))) {
                NetSec.wipe(key); throw new IOException("Bad peer confirmation tag");
            }
            dbg("[P5-INIT] Msg 4 <- " + a.peer + ": F_B HMAC verified=OK (direct channel active)");
            s.setSoTimeout(0);
            Channel ch = new Channel(s, in, out, a.sid, key, "A2B", "B2A", debugWire);
            NetSec.wipe(key);
            synchronized (lock) {
                if (state != State.ESTABLISHING || !a.sid.equals(chatSid)) { ch.close(); return; }
                chatCh = ch; moveNum = 0; state = State.CHATTING;
            }
            srvCh.send("CHAT_ESTABLISHED", NetSec.encode(a.sid));
            info("Direct chat ESTABLISHED with " + a.peer + " (SID=" + a.sid + ").");
            pool.submit(() -> chatLoop(ch));
        } catch (Exception e) {
            closeQuiet(s);
            info("[SECURITY] Direct handshake failed: " + e.getMessage());
            teardown("Direct handshake failed", true);
        }
    }

    private void acceptLoop(ServerSocket ss) {
        while (!ss.isClosed()) {
            Socket inc;
            try { inc = ss.accept(); } catch (IOException e) { break; }
            if (state == State.ESTABLISHING) {
                if (!candPermits.tryAcquire()) { closeQuiet(inc); continue; }
                pool.submit(() -> { try { handleResponderHandshake(inc); } finally { candPermits.release(); } });
            } else if (state == State.CHATTING || state == State.MIGRATING) {
                // Unexpected connection to active exposed port -> count & silently close (no hint!)
                boolean hit = recordEvent(unexpectedTimes, NetSec.UNEXPECTED_LIMIT);
                if (!candPermits.tryAcquire()) closeQuiet(inc);
                else pool.submit(() -> { try { inspectProbe(inc); } finally { candPermits.release(); } });
                if (hit && state == State.CHATTING) pool.submit(() -> triggerMigration("risk: unexpected connections", false));
            } else { closeQuiet(inc); break; }
        }
    }

    private void inspectProbe(Socket probe) {
        try {
            probe.setSoTimeout(300);
            byte[] raw = NetSec.readFrame(new DataInputStream(probe.getInputStream()));
            if (raw != null && raw.length > 0 && recordEvent(invalidHsTimes, NetSec.INVALID_HS_LIMIT) && state == State.CHATTING) {
                pool.submit(() -> triggerMigration("risk: invalid handshakes", false));
            }
        } catch (IOException ignored) {
        } finally { closeQuiet(probe); }
    }

    private void handleResponderHandshake(Socket s) {
        try {
            s.setSoTimeout(NetSec.HANDSHAKE_TIMEOUT);
            DataInputStream in = new DataInputStream(s.getInputStream());
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            Approval a;
            long dl = System.currentTimeMillis() + NetSec.SETUP_TIMEOUT;
            synchronized (lock) {
                while (approval == null && state == State.ESTABLISHING && System.currentTimeMillis() < dl) lock.wait(200);
                a = approval;
            }
            if (a == null || state != State.ESTABLISHING) { closeQuiet(s); return; }

            List<byte[]> m1 = NetSec.decode(Objects.requireNonNull(NetSec.readFrame(in)));
            if (m1.size() != 5) { recordEvent(invalidHsTimes, NetSec.INVALID_HS_LIMIT); closeQuiet(s); return; }
            String sid = NetSec.str(m1.get(0)), init = NetSec.str(m1.get(1)), resp = NetSec.str(m1.get(2));
            byte[] na = m1.get(3); BigInteger x = NetSec.bigInt(m1.get(4));
            if (!a.sid.equals(sid) || !a.peer.equals(init) || !user.equals(resp) || na.length != 16 || !NetSec.isValidDh(x)) {
                info("[SECURITY] Rejected unexpected/invalid direct handshake on port " + activePort);
                recordEvent(invalidHsTimes, NetSec.INVALID_HS_LIMIT); closeQuiet(s); return;
            }
            byte[] nb = NetSec.randBytes(16);
            BigInteger privB = NetSec.dhPrivate(), y = NetSec.dhPublic(privB);
            byte[] td = NetSec.encode("CHAT-HANDSHAKE", NetSec.VERSION, NetSec.GROUP_ID, sid, init, resp, na, nb, x, y);
            byte[] sigB = NetSec.rsaSign(myKey, "RESPONDER-PROOF", td);
            NetSec.writeFrame(out, NetSec.encode(sid, nb, y, sigB));
            dbg("[P5-RESP] Msg 1/2 <-> " + init + ": SID/DH X valid=OK, signed RESPONDER-PROOF sent");

            List<byte[]> m3 = NetSec.decode(Objects.requireNonNull(NetSec.readFrame(in)));
            byte[] sigA = m3.get(1), faRx = m3.get(2);
            if (!sid.equals(NetSec.str(m3.get(0))) || !NetSec.rsaVerify(userPubs.get(init), "INITIATOR-PROOF", td, sigA)) {
                info("[SECURITY] Rejected forged peer RSA signature on port " + activePort);
                recordEvent(invalidHsTimes, NetSec.INVALID_HS_LIMIT); closeQuiet(s); return;
            }
            byte[] key = NetSec.deriveKey(x, privB, td);
            byte[] faExp = NetSec.hmac(key, NetSec.encode("INITIATOR-FINISHED", td, sigB, sigA));
            if (!NetSec.eq(faExp, faRx)) { NetSec.wipe(key); closeQuiet(s); return; }
            dbg("[P5-RESP] Msg 3/4 <-> " + init + ": RSA INITIATOR-PROOF=OK, DH key K derived, F_A=OK, F_B sent");
            byte[] fb = NetSec.hmac(key, NetSec.encode("RESPONDER-FINISHED", td, sigB, sigA));

            s.setSoTimeout(0);
            Channel ch = new Channel(s, in, out, sid, key, "B2A", "A2B", debugWire);
            NetSec.wipe(key);
            synchronized (lock) {
                if (state != State.ESTABLISHING || !sid.equals(chatSid)) { ch.close(); return; }
                peerHost = s.getInetAddress().getHostAddress();
                chatCh = ch; moveNum = 0; state = State.CHATTING;
                unexpectedTimes.clear(); invalidHsTimes.clear();
                if (scheduleSec > 0) {
                    schedMove = sched.scheduleAtFixedRate(
                        () -> triggerMigration("scheduled (" + scheduleSec + "s)", false),
                        scheduleSec, scheduleSec, TimeUnit.SECONDS);
                }
            }
            NetSec.writeFrame(out, NetSec.encode(sid, fb));
            srvCh.send("CHAT_ESTABLISHED", NetSec.encode(sid));
            info("Direct chat ESTABLISHED with " + init + " (SID=" + sid + ", port=" + activePort + ").");
            pool.submit(() -> chatLoop(ch));
        } catch (Exception e) {
            recordEvent(invalidHsTimes, NetSec.INVALID_HS_LIMIT);
            closeQuiet(s);
        }
    }

    // ---- Chat Loop & Protocol 8 Migration Handover ----

    private void chatLoop(Channel ch) {
        try {
            while (!ch.isClosed()) {
                Channel.Frame f = ch.receive();
                if (f == null) { if (state == State.CHATTING || state == State.MIGRATING) teardown("Peer disconnected", true); break; }
                List<byte[]> p = NetSec.decode(f.payload());
                switch (f.type()) {
                    case "CHAT_MSG" -> System.out.println("[" + chatPeer + "]: " + NetSec.str(p.get(0)));
                    case "CHAT_END" -> { info("Peer ended chat."); teardown("Ended by peer", true); return; }
                    case "MOVE" -> {
                        int mNum = NetSec.i32(p.get(0)), newPort = NetSec.i32(p.get(1));
                        synchronized (lock) {
                            if (state != State.CHATTING || pendingMove != null || mNum <= moveNum)
                                throw new Channel.AuthException("Bad MOVE");
                            state = State.MIGRATING; moveNum = mNum; pendingMove = new Migration(mNum, newPort, null);
                        }
                        info("[MTD] Received MOVE #" + mNum + " -> port " + newPort + ". Sending MOVE_ACK...");
                        ch.send("MOVE_ACK", NetSec.encode(mNum));
                    }
                    case "MOVE_ACK" -> {
                        int mNum = NetSec.i32(p.get(0));
                        Migration m;
                        synchronized (lock) {
                            m = pendingMove;
                            if (state != State.MIGRATING || m == null || m.newListener == null || m.num != mNum)
                                throw new Channel.AuthException("Bad MOVE_ACK");
                        }
                        ch.send("MOVE_READY", NetSec.encode(mNum));
                        if (!m.done.await(NetSec.MIGRATE_TIMEOUT, TimeUnit.MILLISECONDS) || !m.ok) return;
                    }
                    case "MOVE_READY" -> {
                        int mNum = NetSec.i32(p.get(0));
                        Migration m;
                        synchronized (lock) {
                            m = pendingMove;
                            if (state != State.MIGRATING || m == null || m.newListener != null || m.num != mNum)
                                throw new Channel.AuthException("Bad MOVE_READY");
                        }
                        if (!initiatorHandover(ch, m)) return;
                    }
                    default -> throw new Channel.AuthException("Unexpected frame: " + f.type());
                }
            }
        } catch (Channel.AuthException ae) {
            info("[SECURITY] Direct channel violation: " + ae.getMessage());
            teardown("Security violation", true);
        } catch (Exception e) {
            if (state == State.CHATTING || state == State.MIGRATING) teardown("Socket error", true);
        }
    }

    private boolean initiatorHandover(Channel ch, Migration m) {
        Socket ns = null;
        try {
            ns = new Socket(peerHost, m.newPort);
            ns.setSoTimeout(NetSec.MIGRATE_TIMEOUT);
            DataInputStream nIn = new DataInputStream(ns.getInputStream());
            DataOutputStream nOut = new DataOutputStream(ns.getOutputStream());

            ch.sendOn(nOut, "RESUME", NetSec.encode(m.num));
            Channel.Frame res = ch.verifyCandidate(Objects.requireNonNull(NetSec.readFrame(nIn)), "RESUMED");
            if (NetSec.i32(NetSec.decode(res.payload()).get(0)) != m.num) throw new Channel.AuthException("Bad RESUMED");

            ns.setSoTimeout(0);
            ch.switchSocket(ns, nIn, nOut);
            ServerSocket oldSs; ScheduledFuture<?> oldSched; int oldPort; List<String> queued;
            synchronized (lock) {
                oldSs = activeListener; oldSched = schedMove; oldPort = isResponder ? activePort : -1;
                activeListener = null; schedMove = null; isResponder = false;
                activePort = m.newPort; pendingMove = null; state = State.CHATTING;
                queued = new ArrayList<>(outQueue); outQueue.clear();
            }
            if (oldSched != null) oldSched.cancel(false);
            closeQuiet(oldSs);
            info("[MTD] Migration #" + m.num + " COMPLETE -> connected to " + peerHost + ":" + m.newPort
                + (oldPort > 0 ? " (retired local port " + oldPort + ")" : "")
                + " (SID=" + chatSid + ", seq=" + ch.sendSeq() + "/" + ch.recvSeq() + ")");
            for (String q : queued) ch.send("CHAT_MSG", NetSec.encode(q));
            return true;
        } catch (Exception e) {
            closeQuiet(ns); teardown("Handover failed", true); return false;
        }
    }

    private void candidateLoop(Migration m) {
        while (!m.newListener.isClosed() && !m.ok && state == State.MIGRATING) {
            Socket cand;
            try { cand = m.newListener.accept(); } catch (IOException e) { break; }
            if (!candPermits.tryAcquire()) { closeQuiet(cand); continue; }
            pool.submit(() -> { try { handleCandidate(m, cand); } finally { candPermits.release(); } });
        }
    }

    private void handleCandidate(Migration m, Socket cand) {
        try {
            cand.setSoTimeout(1500);
            DataInputStream nIn = new DataInputStream(cand.getInputStream());
            DataOutputStream nOut = new DataOutputStream(cand.getOutputStream());
            byte[] raw = NetSec.readFrame(nIn);
            if (raw == null) { closeQuiet(cand); return; }

            Channel ch;
            synchronized (lock) {
                if (state != State.MIGRATING || pendingMove != m || chatCh == null) { closeQuiet(cand); return; }
                ch = chatCh;
            }
            Channel.Frame res = ch.verifyCandidate(raw, "RESUME");
            if (NetSec.i32(NetSec.decode(res.payload()).get(0)) != m.num) { closeQuiet(cand); return; }

            cand.setSoTimeout(0);
            ch.sendOn(nOut, "RESUMED", NetSec.encode(m.num));
            ch.switchSocket(cand, nIn, nOut);

            ServerSocket oldSs; int oldPort; List<String> queued;
            synchronized (lock) {
                if (m.timer != null) m.timer.cancel(false);
                oldSs = activeListener; oldPort = isResponder ? activePort : -1;
                activeListener = m.newListener; activePort = m.newPort; isResponder = true;
                pendingMove = null; state = State.CHATTING; m.ok = true;
                unexpectedTimes.clear(); invalidHsTimes.clear();
                if (scheduleSec > 0 && schedMove == null) {
                    schedMove = sched.scheduleAtFixedRate(
                        () -> triggerMigration("scheduled (" + scheduleSec + "s)", false),
                        scheduleSec, scheduleSec, TimeUnit.SECONDS);
                }
                queued = new ArrayList<>(outQueue); outQueue.clear();
            }
            closeQuiet(oldSs); // Retire old listening port immediately!
            pool.submit(() -> acceptLoop(m.newListener));
            m.done.countDown();
            info("[MTD] Migration #" + m.num + " COMPLETE ("
                + (oldPort > 0 ? "retired port " + oldPort + " -> " : "")
                + "active listener " + m.newPort + ", SID=" + chatSid + ", seq=" + ch.sendSeq() + "/" + ch.recvSeq() + ")");
            for (String q : queued) ch.send("CHAT_MSG", NetSec.encode(q));
        } catch (IOException e) {
            closeQuiet(cand);
        }
    }

    // ---- Helpers ----

    private boolean recordEvent(Deque<Long> q, int threshold) {
        synchronized (lock) {
            long now = System.currentTimeMillis();
            q.addLast(now);
            while (!q.isEmpty() && (now - q.peekFirst()) > NetSec.RISK_WINDOW_MS) q.removeFirst();
            return q.size() >= threshold;
        }
    }

    private ServerSocket bindRandomPort(int exclude) throws IOException {
        List<Integer> ports = new ArrayList<>();
        for (int p = poolStart; p <= poolEnd; p++) if (p != exclude) ports.add(p);
        for (int i = ports.size() - 1; i > 0; i--) Collections.swap(ports, i, NetSec.randInt(i + 1));
        InetAddress addr = InetAddress.getByName(listenHost);
        for (int p : ports) {
            try { return new ServerSocket(p, 50, addr); } catch (IOException ignored) {}
        }
        throw new IOException("No free port in [" + poolStart + ", " + poolEnd + "]");
    }

    private void failMigration(String reason) {
        Migration m;
        synchronized (lock) { m = pendingMove; pendingMove = null; }
        if (m != null) { if (m.timer != null) m.timer.cancel(false); closeQuiet(m.newListener); m.done.countDown(); }
        teardown(reason, true);
    }

    private void teardown(String reason, boolean notifySrv) {
        Channel ch; ServerSocket ss; Migration m; ScheduledFuture<?> sm; String sid;
        synchronized (lock) {
            ch = chatCh; ss = activeListener; m = pendingMove; sm = schedMove; sid = chatSid;
            chatCh = null; activeListener = null; pendingMove = null; schedMove = null;
            approval = null; chatSid = null; chatPeer = null; activePort = -1; outQueue.clear();
            if (state != State.DISCONNECTED) state = State.AVAILABLE;
            lock.notifyAll();
        }
        if (sm != null) sm.cancel(false);
        if (m != null) { if (m.timer != null) m.timer.cancel(false); closeQuiet(m.newListener); m.done.countDown(); }
        if (ch != null) ch.close();
        closeQuiet(ss);
        if (notifySrv && sid != null && srvCh != null && !srvCh.isClosed()) {
            try { srvCh.send("CHAT_RELEASE", NetSec.encode(sid)); } catch (IOException ignored) {}
        }
        if (sid != null) info("Session " + sid + " closed (" + reason + "). State: " + state);
    }

    private void info(String s) { System.out.println("[" + user + "] " + s); }
    private void dbg(String s) { if (debug) info("[DEBUG]" + s); }
    private static void closeQuiet(Closeable c) { if (c != null) try { c.close(); } catch (IOException ignored) {} }

    public void runCli() throws IOException {
        System.out.println("Commands: /list | /chat <user> | /accept | /decline | /migrate | /status | /wire | /end | /quit");
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
        for (String line; state != State.DISCONNECTED && (line = br.readLine()) != null; ) {
            String t = line.trim();
            if (t.isEmpty()) continue;
            if (!t.startsWith("/")) { sendChat(line); continue; }
            String[] parts = t.split("\\s+", 2);
            switch (parts[0].toLowerCase()) {
                case "/list" -> requestList();
                case "/chat" -> { if (parts.length > 1) requestChat(parts[1].trim()); else info("Usage: /chat <user>"); }
                case "/accept" -> acceptInvite();
                case "/decline" -> declineInvite();
                case "/migrate" -> triggerMigration("manual", true);
                case "/status" -> printStatus();
                case "/wire" -> toggleWire();
                case "/end" -> endChat();
                case "/quit", "/exit" -> { disconnect(); return; }
                default -> info("Unknown command: " + parts[0]);
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: java secureim.IMClient <user> [--host 127.0.0.1] [--port 5000] "
                + "[--keys keys] [--pool-start 6100] [--pool-end 6199] [--schedule-sec 120] [--debug-wire]");
            System.exit(1);
        }
        String u = args[0], host = "127.0.0.1", listen = "127.0.0.1";
        int port = 5000, pStart = 6100, pEnd = 6199; long schedSec = 120; boolean debugWire = false, debug = false;
        Path keys = Path.of("keys");
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--host" -> host = args[++i];
                case "--port" -> port = Integer.parseInt(args[++i]);
                case "--listen" -> listen = args[++i];
                case "--keys" -> keys = Path.of(args[++i]);
                case "--pool-start" -> pStart = Integer.parseInt(args[++i]);
                case "--pool-end" -> pEnd = Integer.parseInt(args[++i]);
                case "--schedule-sec" -> schedSec = Long.parseLong(args[++i]);
                case "--debug" -> debug = true;
                case "--debug-wire" -> debugWire = true;
            }
        }
        IMClient c = new IMClient(u, host, port, listen, keys, pStart, pEnd, schedSec, debugWire, debug);
        Runtime.getRuntime().addShutdownHook(new Thread(c::disconnect));
        c.connect();
        c.runCli();
    }
}
