package secureim;

import java.io.*;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.List;

/**
 * Live security attack and MTD flood tool for demonstrating protocol defenses.
 * Modes: all-attacks | impersonate | replay-auth | tamper-msg | replay-msg | fabricate-msg | flood
 */
public class AttackDemo {
    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.out.println("Usage: java secureim.AttackDemo <all-attacks|impersonate|replay-auth|tamper-msg|replay-msg|fabricate-msg|flood> [args]");
            System.exit(1);
        }
        String mode = args[0].toLowerCase();
        String host = args.length > 1 ? args[1] : "127.0.0.1";
        int port = args.length > 2 ? Integer.parseInt(args[2]) : 5000;
        String user = args.length > 3 ? args[3] : "charlie";
        Path keys = args.length > 4 ? Path.of(args[4]) : Path.of("keys");

        switch (mode) {
            case "all-attacks" -> {
                Path k = args.length > 3 ? Path.of(args[3]) : Path.of("keys");
                check(impersonate(host, port, "alice", k), "impersonate"); Thread.sleep(150);
                check(replayAuth(host, port, "charlie", k), "replay-auth"); Thread.sleep(150);
                check(tamperMsg(host, port, "charlie", k), "tamper-msg"); Thread.sleep(150);
                check(replayMsg(host, port, "charlie", k), "replay-msg"); Thread.sleep(150);
                check(fabricateMsg(host, port, "charlie", k), "fabricate-msg");
                System.out.println("\nALL 5 LIVE ATTACK CHECKS PASSED (REJECTED BY SERVER).");
            }
            case "impersonate" -> impersonate(host, port, args.length > 3 ? args[3] : "alice", keys);
            case "replay-auth" -> replayAuth(host, port, user, keys);
            case "tamper-msg" -> tamperMsg(host, port, user, keys);
            case "replay-msg" -> replayMsg(host, port, user, keys);
            case "fabricate-msg" -> fabricateMsg(host, port, user, keys);
            case "flood" -> flood(host, port, args.length > 3 ? Integer.parseInt(args[3]) : 25,
                                  args.length > 4 ? args[4] : "connect");
            default -> System.exit(1);
        }
    }

    private record RawConn(Socket s, DataInputStream in, DataOutputStream out, String cid, Channel ch) {}

    private static RawConn rawAuth(String host, int port, String user, Path keys) throws Exception {
        PrivateKey sk = NetSec.loadPrivateKey(keys, user);
        Socket s = new Socket(host, port);
        s.setSoTimeout(3000);
        DataInputStream in = new DataInputStream(s.getInputStream());
        DataOutputStream out = new DataOutputStream(s.getOutputStream());
        byte[] nc = NetSec.randBytes(16);
        BigInteger a = NetSec.dhPrivate(), x = NetSec.dhPublic(a);
        NetSec.writeFrame(out, NetSec.encode(NetSec.VERSION, NetSec.GROUP_ID, user, nc, x));

        List<byte[]> m2 = NetSec.decode(NetSec.readFrame(in));
        String cid = NetSec.str(m2.get(0)); byte[] ns = m2.get(1);
        BigInteger y = NetSec.bigInt(m2.get(2)); byte[] sigS = m2.get(3);
        byte[] t = NetSec.encode("CS-HANDSHAKE", NetSec.VERSION, NetSec.GROUP_ID, user, NetSec.SERVER_ID, cid, nc, ns, x, y);
        byte[] sigC = NetSec.rsaSign(sk, "CLIENT-PROOF", t);
        byte[] key = NetSec.deriveKey(y, a, t);
        byte[] fc = NetSec.hmac(key, NetSec.encode("CLIENT-FINISHED", t, sigS, sigC));
        NetSec.writeFrame(out, NetSec.encode(cid, sigC, fc));
        NetSec.readFrame(in); // Message 4
        return new RawConn(s, in, out, cid, new Channel(s, in, out, cid, key, "C2S", "S2C", false));
    }

    public static boolean impersonate(String host, int port, String target, Path keys) throws Exception {
        System.out.println("[ATTACK] Impersonate '" + target + "' with eve.key");
        PrivateKey eveKey = NetSec.loadPrivateKey(keys, "eve");
        try (Socket s = new Socket(host, port)) {
            s.setSoTimeout(3000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            byte[] nc = NetSec.randBytes(16);
            BigInteger a = NetSec.dhPrivate(), x = NetSec.dhPublic(a);
            NetSec.writeFrame(out, NetSec.encode(NetSec.VERSION, NetSec.GROUP_ID, target, nc, x));
            byte[] raw2 = NetSec.readFrame(in);
            if (raw2 == null) { System.out.println("  PASS: Rejected before Message 2."); return true; }
            List<byte[]> m2 = NetSec.decode(raw2);
            String cid = NetSec.str(m2.get(0)); byte[] ns = m2.get(1);
            BigInteger y = NetSec.bigInt(m2.get(2)); byte[] sigS = m2.get(3);
            byte[] t = NetSec.encode("CS-HANDSHAKE", NetSec.VERSION, NetSec.GROUP_ID, target, NetSec.SERVER_ID, cid, nc, ns, x, y);
            byte[] badSig = NetSec.rsaSign(eveKey, "CLIENT-PROOF", t);
            byte[] k = NetSec.deriveKey(y, a, t);
            NetSec.writeFrame(out, NetSec.encode(cid, badSig, NetSec.hmac(k, NetSec.encode("CLIENT-FINISHED", t, sigS, badSig))));
            boolean ok = NetSec.readFrame(in) == null;
            System.out.println(ok ? "  PASS: Server rejected forged signature." : "  FAIL!");
            return ok;
        }
    }

    public static boolean replayAuth(String host, int port, String user, Path keys) throws Exception {
        System.out.println("[ATTACK] Replay recorded Message 3 for '" + user + "'");
        PrivateKey sk = NetSec.loadPrivateKey(keys, user);
        byte[] m3Saved;
        try (Socket s1 = new Socket(host, port)) {
            s1.setSoTimeout(3000);
            DataInputStream in = new DataInputStream(s1.getInputStream());
            DataOutputStream out = new DataOutputStream(s1.getOutputStream());
            byte[] nc = NetSec.randBytes(16); BigInteger a = NetSec.dhPrivate(), x = NetSec.dhPublic(a);
            NetSec.writeFrame(out, NetSec.encode(NetSec.VERSION, NetSec.GROUP_ID, user, nc, x));
            List<byte[]> m2 = NetSec.decode(NetSec.readFrame(in));
            String cid = NetSec.str(m2.get(0)); byte[] ns = m2.get(1);
            BigInteger y = NetSec.bigInt(m2.get(2)); byte[] sigS = m2.get(3);
            byte[] t = NetSec.encode("CS-HANDSHAKE", NetSec.VERSION, NetSec.GROUP_ID, user, NetSec.SERVER_ID, cid, nc, ns, x, y);
            byte[] sigC = NetSec.rsaSign(sk, "CLIENT-PROOF", t);
            byte[] k = NetSec.deriveKey(y, a, t);
            m3Saved = NetSec.encode(cid, sigC, NetSec.hmac(k, NetSec.encode("CLIENT-FINISHED", t, sigS, sigC)));
            NetSec.writeFrame(out, m3Saved); NetSec.readFrame(in);
        }
        Thread.sleep(150);
        try (Socket s2 = new Socket(host, port)) {
            s2.setSoTimeout(3000);
            DataInputStream in = new DataInputStream(s2.getInputStream());
            DataOutputStream out = new DataOutputStream(s2.getOutputStream());
            NetSec.writeFrame(out, NetSec.encode(NetSec.VERSION, NetSec.GROUP_ID, user, NetSec.randBytes(16), NetSec.dhPublic(NetSec.dhPrivate())));
            NetSec.readFrame(in); // Fresh Message 2
            NetSec.writeFrame(out, m3Saved);
            boolean ok = NetSec.readFrame(in) == null;
            System.out.println(ok ? "  PASS: Server rejected replayed Message 3." : "  FAIL!");
            return ok;
        }
    }

    public static boolean tamperMsg(String host, int port, String user, Path keys) throws Exception {
        System.out.println("[ATTACK] Flip 1 bit in protected ciphertext");
        RawConn c = rawAuth(host, port, user, keys);
        try (Socket ignored = c.s) {
            List<byte[]> f = NetSec.decode(c.ch.buildFrame("LIST_REQ", NetSec.encode(), 0));
            f.get(1)[0] ^= 0x01;
            NetSec.writeFrame(c.out, NetSec.encode(f.get(0), f.get(1), f.get(2)));
            boolean ok = NetSec.readFrame(c.in) == null;
            System.out.println(ok ? "  PASS: Server rejected tampered frame." : "  FAIL!");
            return ok;
        }
    }

    public static boolean replayMsg(String host, int port, String user, Path keys) throws Exception {
        System.out.println("[ATTACK] Replay valid protected frame (seq=0 twice)");
        RawConn c = rawAuth(host, port, user, keys);
        try (Socket ignored = c.s) {
            byte[] frame = c.ch.buildFrame("LIST_REQ", NetSec.encode(), 0);
            NetSec.writeFrame(c.out, frame);
            if (c.ch.receive() == null) return false;
            NetSec.writeFrame(c.out, frame); // Replay
            boolean ok = NetSec.readFrame(c.in) == null;
            System.out.println(ok ? "  PASS: Server rejected replayed seq=0 frame." : "  FAIL!");
            return ok;
        }
    }

    public static boolean fabricateMsg(String host, int port, String user, Path keys) throws Exception {
        System.out.println("[ATTACK] Fabricate protected frame with random MAC tag");
        RawConn c = rawAuth(host, port, user, keys);
        try (Socket ignored = c.s) {
            byte[] hdr = NetSec.encode(c.cid, "C2S", "LIST_REQ", 0L, NetSec.randBytes(16));
            NetSec.writeFrame(c.out, NetSec.encode(hdr, NetSec.randBytes(8), NetSec.randBytes(32)));
            boolean ok = NetSec.readFrame(c.in) == null;
            System.out.println(ok ? "  PASS: Server rejected fabricated frame." : "  FAIL!");
            return ok;
        }
    }

    public static boolean flood(String host, int port, int count, String type) throws Exception {
        System.out.println("[ATTACK] Flood " + host + ":" + port + " (" + count + " " + type + " probes)");
        int accepted = 0, leaked = 0;
        for (int i = 0; i < count; i++) {
            try (Socket s = new Socket(host, port)) {
                accepted++;
                s.setSoTimeout(i == 0 ? 150 : 30);
                if ("invalid".equalsIgnoreCase(type)) {
                    NetSec.writeFrame(new DataOutputStream(s.getOutputStream()),
                        NetSec.encode("BAD-SID", "eve", "bob", NetSec.randBytes(16), BigInteger.TEN));
                }
                if (s.getInputStream().read() != -1) leaked++;
            } catch (IOException ignored) {}
            Thread.sleep(15);
        }
        Thread.sleep(700);
        boolean retired;
        try (Socket check = new Socket(host, port)) { retired = false; }
        catch (IOException expected) { retired = true; }
        System.out.println("  Accepted=" + accepted + ", leakedBytes=" + leaked + ", oldPortRetired=" + retired);
        System.out.println((retired && leaked == 0) ? "  PASS: Migrated with zero hints; old port retired." : "  FAIL!");
        return retired && leaked == 0;
    }

    private static void check(boolean ok, String name) { if (!ok) throw new AssertionError("FAILED: " + name); }
}
