package secureim;

import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.nio.file.Path;
import java.security.*;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;

/**
 * Central coordination server: authenticates users (Protocol 4), tracks availability,
 * and coordinates chat invitations/approvals/releases (Protocols 2 & 7).
 * Never relays chat messages or sees the direct chat key.
 */
public class IMServer {
    private enum State { AVAILABLE, PENDING, ESTABLISHING, CHATTING }

    private static final class User {
        final String name, cid, ip;
        final Channel ch;
        State state = State.AVAILABLE;
        String inviteId, sid;
        User(String name, String cid, String ip, Channel ch) {
            this.name = name; this.cid = cid; this.ip = ip; this.ch = ch;
        }
    }

    private static final class Invite {
        final String id, init, resp;
        ScheduledFuture<?> timer;
        Invite(String id, String init, String resp) { this.id = id; this.init = init; this.resp = resp; }
    }

    private static final class Session {
        final String sid, init, resp;
        boolean initEst, respEst;
        ScheduledFuture<?> timer;
        Session(String sid, String init, String resp) { this.sid = sid; this.init = init; this.resp = resp; }
        boolean has(String u) { return init.equals(u) || resp.equals(u); }
    }

    private final String host;
    private final int port;
    private final PrivateKey serverKey;
    private final Map<String, PublicKey> userPubs;
    private final boolean debugWire;
    private final boolean debug;
    private final PrintWriter logWriter;
    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    private final Object lock = new Object();
    private final Map<String, User> users = new HashMap<>();
    private final Map<String, Invite> invites = new HashMap<>();
    private final Map<String, Session> sessions = new HashMap<>();

    private final Semaphore hsPermits = new Semaphore(32);
    private final ExecutorService pool = Executors.newCachedThreadPool();
    private final ScheduledExecutorService sched = Executors.newScheduledThreadPool(2);
    private volatile ServerSocket serverSock;
    private volatile boolean running;

    public IMServer(String host, int port, Path keysDir, boolean debugWire) throws IOException {
        this(host, port, keysDir, debugWire, false, null);
    }

    public IMServer(String host, int port, Path keysDir, boolean debugWire, boolean debug, Path logFile) throws IOException {
        this.host = host;
        this.port = port;
        this.serverKey = NetSec.loadPrivateKey(keysDir, "server");
        this.userPubs = NetSec.loadUserDirectory(keysDir);
        this.debugWire = debugWire;
        this.debug = debug;
        this.logWriter = logFile != null ? new PrintWriter(new FileWriter(logFile.toFile(), true), true) : null;
    }

    public void start() throws IOException {
        serverSock = new ServerSocket(port, 50, InetAddress.getByName(host));
        running = true;
        log("Listening on " + host + ":" + port + " (" + userPubs.size() + " users)");
        while (running) {
            try {
                Socket s = serverSock.accept();
                pool.submit(() -> handleClient(s));
            } catch (IOException e) {
                if (running) log("Accept error: " + e.getMessage());
            }
        }
    }

    public void stop() {
        running = false;
        try { if (serverSock != null) serverSock.close(); } catch (IOException ignored) {}
        List<User> all;
        synchronized (lock) {
            all = new ArrayList<>(users.values());
            users.clear(); invites.clear(); sessions.clear();
        }
        all.forEach(u -> u.ch.close());
        sched.shutdownNow();
        pool.shutdownNow();
        if (logWriter != null) logWriter.close();
    }

    private void handleClient(Socket sock) {
        User u = null;
        boolean permit = false;
        try {
            if (!hsPermits.tryAcquire()) { sock.close(); return; }
            permit = true;
            sock.setSoTimeout(NetSec.HANDSHAKE_TIMEOUT);
            DataInputStream in = new DataInputStream(sock.getInputStream());
            DataOutputStream out = new DataOutputStream(sock.getOutputStream());

            u = authenticate(sock, in, out);
            hsPermits.release();
            permit = false;
            if (u == null) { sock.close(); return; }

            sock.setSoTimeout(0);
            log("Authenticated: " + u.name + " (CID=" + u.cid + ")");
            while (running && !u.ch.isClosed()) {
                Channel.Frame f = u.ch.receive();
                if (f == null || !dispatch(u, f)) break;
            }
        } catch (Channel.AuthException ae) {
            log("[SECURITY] Rejected frame from " + (u != null ? u.name : sock.getRemoteSocketAddress()) + ": " + ae.getMessage());
        } catch (IOException ignored) {
        } finally {
            if (permit) hsPermits.release();
            if (u != null) cleanup(u);
            else try { sock.close(); } catch (IOException ignored) {}
        }
    }

    /** Protocol 4: Mutual RSA+DH handshake. */
    private User authenticate(Socket sock, DataInputStream in, DataOutputStream out) throws IOException {
        // Message 1: v, G, U, N_C, X
        byte[] raw1 = NetSec.readFrame(in);
        if (raw1 == null) return null;
        List<byte[]> m1 = NetSec.decode(raw1);
        if (m1.size() != 5) return null;
        String v = NetSec.str(m1.get(0)), g = NetSec.str(m1.get(1)), name = NetSec.str(m1.get(2));
        byte[] nc = m1.get(3);
        BigInteger x = NetSec.bigInt(m1.get(4));
        PublicKey userPub = userPubs.get(name);
        if (!NetSec.VERSION.equals(v) || !NetSec.GROUP_ID.equals(g) || userPub == null
                || nc.length != 16 || !NetSec.isValidDh(x)) {
            log("[AUTH] Rejected hello for '" + name + "'");
            return null;
        }
        debug("[AUTH] Msg 1 <- " + name + ": v=" + v + ", G=" + g + ", N_C=" + NetSec.toHex(nc, 8)
            + ", X=" + NetSec.toHex(NetSec.bigIntBytes(x, NetSec.DH_BYTES), 8) + " (DH subgroup valid=OK)");

        // Message 2: CID, N_S, Y, [T]_Server
        String cid = NetSec.randId("CID");
        byte[] ns = NetSec.randBytes(16);
        BigInteger b = NetSec.dhPrivate(), y = NetSec.dhPublic(b);
        byte[] t = NetSec.encode("CS-HANDSHAKE", v, g, name, NetSec.SERVER_ID, cid, nc, ns, x, y);
        byte[] sigS = NetSec.rsaSign(serverKey, "SERVER-PROOF", t);
        NetSec.writeFrame(out, NetSec.encode(cid, ns, y, sigS));
        debug("[AUTH] Msg 2 -> " + name + ": CID=" + cid + ", N_S=" + NetSec.toHex(ns, 8)
            + ", Y=" + NetSec.toHex(NetSec.bigIntBytes(y, NetSec.DH_BYTES), 8) + ", signed SERVER-PROOF");

        // Message 3: CID, [T]_Client, F_C
        byte[] raw3 = NetSec.readFrame(in);
        if (raw3 == null) return null;
        List<byte[]> m3 = NetSec.decode(raw3);
        if (m3.size() != 3 || !cid.equals(NetSec.str(m3.get(0)))) {
            log("[AUTH] CID mismatch in Message 3 for " + name);
            return null;
        }
        byte[] sigC = m3.get(1), fcRx = m3.get(2);
        if (!NetSec.rsaVerify(userPub, "CLIENT-PROOF", t, sigC)) {
            log("[AUTH] RSA signature FAILED for " + name);
            return null;
        }

        byte[] key = NetSec.deriveKey(x, b, t);
        byte[] fcExp = NetSec.hmac(key, NetSec.encode("CLIENT-FINISHED", t, sigS, sigC));
        if (!NetSec.eq(fcExp, fcRx)) {
            NetSec.wipe(key);
            log("[AUTH] Confirmation tag F_C FAILED for " + name);
            return null;
        }
        debug("[AUTH] Msg 3 <- " + name + ": CID=" + cid + ", RSA CLIENT-PROOF=OK, DH key K derived, F_C HMAC=OK");
        byte[] fs = NetSec.hmac(key, NetSec.encode("SERVER-FINISHED", t, sigS, sigC));

        Channel ch = new Channel(sock, in, out, cid, key, "S2C", "C2S", debugWire);
        NetSec.wipe(key);
        User u = new User(name, cid, sock.getInetAddress().getHostAddress(), ch);
        synchronized (lock) {
            if (users.containsKey(name)) {
                ch.close();
                log("[AUTH] Duplicate login rejected for already-online user: " + name);
                return null;
            }
            users.put(name, u);
        }

        // Message 4: CID, F_S
        NetSec.writeFrame(out, NetSec.encode(cid, fs));
        debug("[AUTH] Msg 4 -> " + name + ": CID=" + cid + ", F_S sent (protected channel active, state=AVAILABLE)");
        return u;
    }

    private boolean dispatch(User u, Channel.Frame f) throws IOException {
        debug("[FRAME] <- " + u.name + " (" + u.cid + "): type=" + f.type()
            + ", seq=" + f.seq() + ", MAC=OK, payload=" + f.payload().length + "B");
        List<byte[]> p = NetSec.decode(f.payload());
        switch (f.type()) {
            case "LIST_REQ" -> {
                List<String> avail = new ArrayList<>();
                synchronized (lock) {
                    for (User o : users.values())
                        if (!o.name.equals(u.name) && o.state == State.AVAILABLE) avail.add(o.name);
                }
                u.ch.send("LIST_RESP", NetSec.encode(avail.toArray()));
            }
            case "CHAT_REQ" -> {
                if (p.size() != 1) return false;
                requestChat(u, NetSec.str(p.get(0)));
            }
            case "CHAT_ACCEPT" -> {
                if (p.size() != 2) return false;
                acceptChat(u, NetSec.str(p.get(0)), NetSec.i32(p.get(1)));
            }
            case "CHAT_DECLINE" -> {
                if (p.size() != 1) return false;
                String id = NetSec.str(p.get(0));
                synchronized (lock) {
                    Invite inv = invites.get(id);
                    if (inv == null || !inv.resp.equals(u.name)) return true;
                }
                cancelInvite(id, "Declined by " + u.name);
            }
            case "CHAT_ESTABLISHED" -> {
                if (p.size() != 1) return false;
                markEstablished(u, NetSec.str(p.get(0)));
            }
            case "CHAT_RELEASE" -> {
                if (p.size() != 1) return false;
                releaseSession(NetSec.str(p.get(0)), "Ended by " + u.name, u.name);
            }
            case "LOGOUT" -> { return false; }
            default -> { return false; }
        }
        return true;
    }

    private void requestChat(User init, String targetName) {
        User resp = null; String invId = null; String err = null;
        synchronized (lock) {
            if (init.name.equals(targetName)) err = "Cannot chat with yourself.";
            else if (init.state != State.AVAILABLE) err = "You are busy (" + init.state + ").";
            else if ((resp = users.get(targetName)) == null) err = "User '" + targetName + "' is offline.";
            else if (resp.state != State.AVAILABLE) err = "User '" + targetName + "' is busy.";
            else {
                invId = NetSec.randId("INV");
                init.state = resp.state = State.PENDING;
                init.inviteId = resp.inviteId = invId;
                Invite inv = new Invite(invId, init.name, resp.name);
                invites.put(invId, inv);
                final String id = invId;
                inv.timer = sched.schedule(() -> cancelInvite(id, "Invitation expired"), NetSec.INVITE_TIMEOUT, TimeUnit.MILLISECONDS);
            }
        }
        if (err != null) { sendQuiet(init, "ERROR", err); return; }
        log("Invite " + invId + ": " + init.name + " -> " + resp.name);
        try { resp.ch.send("CHAT_INVITE", NetSec.encode(invId, init.name)); }
        catch (IOException e) { cancelInvite(invId, "Delivery failed"); }
    }

    private void acceptChat(User resp, String invId, int port) {
        if (port < 1024 || port > 65535) { sendQuiet(resp, "ERROR", "Bad port"); return; }
        User init = null; String sid = null; String err = null;
        synchronized (lock) {
            Invite inv = invites.get(invId);
            if (inv == null || !inv.resp.equals(resp.name)) { err = "No matching invitation."; }
            else {
                invites.remove(invId);
                if (inv.timer != null) inv.timer.cancel(false);
                init = users.get(inv.init);
                if (init == null || init.state != State.PENDING || resp.state != State.PENDING) {
                    err = "Invitation expired.";
                    if (resp.state == State.PENDING) { resp.state = State.AVAILABLE; resp.inviteId = null; }
                } else {
                    sid = NetSec.randId("SID");
                    init.state = resp.state = State.ESTABLISHING;
                    init.inviteId = resp.inviteId = null;
                    init.sid = resp.sid = sid;
                    Session s = new Session(sid, init.name, resp.name);
                    sessions.put(sid, s);
                    final String sId = sid;
                    s.timer = sched.schedule(() -> releaseSession(sId, "Setup timed out", null), NetSec.SETUP_TIMEOUT, TimeUnit.MILLISECONDS);
                }
            }
        }
        if (err != null) { sendQuiet(resp, "ERROR", err); return; }
        log("Approved " + sid + ": " + init.name + " <-> " + resp.name + " (" + resp.ip + ":" + port + ")");
        try {
            resp.ch.send("CHAT_APPROVAL", NetSec.encode(sid, init.name, "RESPONDER", resp.ip, port));
            init.ch.send("CHAT_APPROVAL", NetSec.encode(sid, resp.name, "INITIATOR", resp.ip, port));
        } catch (IOException e) {
            releaseSession(sid, "Approval delivery failed", null);
        }
    }

    private void markEstablished(User u, String sid) {
        boolean both = false;
        synchronized (lock) {
            Session s = sessions.get(sid);
            if (s == null || !s.has(u.name)) return;
            if (s.init.equals(u.name)) s.initEst = true; else s.respEst = true;
            if (s.initEst && s.respEst) {
                both = true;
                if (s.timer != null) s.timer.cancel(false);
                User a = users.get(s.init), b = users.get(s.resp);
                if (a != null && sid.equals(a.sid)) a.state = State.CHATTING;
                if (b != null && sid.equals(b.sid)) b.state = State.CHATTING;
            }
        }
        if (both) log("Session " + sid + " ESTABLISHED.");
    }

    private void cancelInvite(String id, String reason) {
        User a, b;
        synchronized (lock) {
            Invite inv = invites.remove(id);
            if (inv == null) return;
            if (inv.timer != null) inv.timer.cancel(false);
            a = users.get(inv.init); b = users.get(inv.resp);
            if (a != null && id.equals(a.inviteId)) { a.state = State.AVAILABLE; a.inviteId = null; }
            if (b != null && id.equals(b.inviteId)) { b.state = State.AVAILABLE; b.inviteId = null; }
        }
        if (a != null) sendQuiet(a, "CHAT_CLOSED", id, reason);
        if (b != null) sendQuiet(b, "CHAT_CLOSED", id, reason);
    }

    private void releaseSession(String sid, String reason, String byUser) {
        User a, b;
        synchronized (lock) {
            Session s = sessions.get(sid);
            if (s == null || (byUser != null && !s.has(byUser))) return;
            sessions.remove(sid);
            if (s.timer != null) s.timer.cancel(false);
            a = users.get(s.init); b = users.get(s.resp);
            if (a != null && sid.equals(a.sid)) { a.state = State.AVAILABLE; a.sid = null; }
            if (b != null && sid.equals(b.sid)) { b.state = State.AVAILABLE; b.sid = null; }
        }
        log("Released " + sid + " (" + reason + ")");
        if (a != null && !a.name.equals(byUser)) sendQuiet(a, "CHAT_CLOSED", sid, reason);
        if (b != null && !b.name.equals(byUser)) sendQuiet(b, "CHAT_CLOSED", sid, reason);
    }

    private void cleanup(User u) {
        String invId, sid;
        synchronized (lock) {
            if (users.get(u.name) == u) users.remove(u.name);
            invId = u.inviteId; sid = u.sid;
        }
        u.ch.close();
        if (invId != null) cancelInvite(invId, u.name + " disconnected");
        if (sid != null) releaseSession(sid, u.name + " disconnected", u.name);
        log("Disconnected: " + u.name);
    }

    private void sendQuiet(User u, String type, Object... fields) {
        try { u.ch.send(type, NetSec.encode(fields)); } catch (IOException ignored) {}
    }

    private void log(String s) {
        String line = "[" + LocalTime.now().format(TS_FMT) + "] [SERVER] " + s;
        System.out.println(line);
        if (logWriter != null) logWriter.println(line);
    }

    private void debug(String s) {
        if (debug) log("[DEBUG]" + s);
    }

    public static void main(String[] args) throws Exception {
        String host = "127.0.0.1"; int port = 5000; Path keys = Path.of("keys");
        boolean debugWire = false, debug = false; Path logFile = null;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--host" -> host = args[++i];
                case "--port" -> port = Integer.parseInt(args[++i]);
                case "--keys" -> keys = Path.of(args[++i]);
                case "--debug" -> debug = true;
                case "--debug-wire" -> debugWire = true;
                case "--log-file" -> logFile = Path.of(args[++i]);
            }
        }
        IMServer srv = new IMServer(host, port, keys, debugWire, debug, logFile);
        if (logFile != null) srv.log("Logging to file: " + logFile.toAbsolutePath());
        Runtime.getRuntime().addShutdownHook(new Thread(srv::stop));
        srv.start();
    }
}
