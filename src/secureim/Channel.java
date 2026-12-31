package secureim;

import java.io.*;
import java.net.Socket;
import java.util.*;

/**
 * Protected Encrypt-then-MAC channel (Protocol 6).
 *
 * Frame = E(H_m, C, F) where:
 *   H_m = E(id, dir, type, seq, nonce)
 *   C   = P XOR mask(K, id, dir, seq, nonce)
 *   F   = HMAC_K(E("TAG", H_m, C))
 */
public class Channel {
    public record Frame(String type, long seq, byte[] payload) {}

    public static final class AuthException extends IOException {
        public AuthException(String msg) { super(msg); }
    }

    private final String id, sendDir, recvDir;
    private final byte[] key;
    private volatile boolean debugWire;
    private final Object sendLock = new Object(), recvLock = new Object();

    private volatile Socket socket;
    private volatile DataInputStream in;
    private volatile DataOutputStream out;
    private volatile long sendSeq = 0, recvSeq = 0;
    private volatile boolean closed = false;

    public Channel(Socket sock, DataInputStream in, DataOutputStream out,
                   String id, byte[] key, String sendDir, String recvDir, boolean debugWire) {
        this.socket = sock;
        this.in = in;
        this.out = out;
        this.id = id;
        this.key = Arrays.copyOf(key, key.length);
        this.sendDir = sendDir;
        this.recvDir = recvDir;
        this.debugWire = debugWire;
    }

    public String id() { return id; }
    public boolean isClosed() { return closed; }
    public boolean toggleDebugWire() { debugWire = !debugWire; return debugWire; }
    public long sendSeq() { return sendSeq; }
    public long recvSeq() { return recvSeq; }

    public byte[] buildFrame(String type, byte[] payload, long seq) {
        byte[] nonce = NetSec.randBytes(16);
        byte[] hdr = NetSec.encode(id, sendDir, type, seq, nonce);
        byte[] ct = NetSec.xorMask(key, id, sendDir, seq, nonce, payload);
        byte[] tag = NetSec.hmac(key, NetSec.encode("TAG", hdr, ct));
        return NetSec.encode(hdr, ct, tag);
    }

    public void send(String type, byte[] payload) throws IOException {
        synchronized (sendLock) {
            if (closed) throw new IOException("Channel closed");
            byte[] frame = buildFrame(type, payload, sendSeq);
            if (debugWire) System.out.println("[WIRE-OUT " + id + " seq=" + sendSeq + " " + type + "] " + NetSec.toHex(frame, 40));
            NetSec.writeFrame(out, frame);
            sendSeq++;
        }
    }

    public void sendOn(DataOutputStream targetOut, String type, byte[] payload) throws IOException {
        synchronized (sendLock) {
            if (closed) throw new IOException("Channel closed");
            byte[] frame = buildFrame(type, payload, sendSeq);
            if (debugWire) System.out.println("[WIRE-OUT " + id + " seq=" + sendSeq + " " + type + "] " + NetSec.toHex(frame, 40));
            NetSec.writeFrame(targetOut, frame);
            sendSeq++;
        }
    }

    public Frame receive() throws IOException {
        if (closed) return null;
        DataInputStream curIn = this.in;
        byte[] raw = NetSec.readFrame(curIn);
        if (raw == null) return null;
        if (debugWire) System.out.println("[WIRE-IN " + id + "] " + NetSec.toHex(raw, 40));
        synchronized (recvLock) {
            if (closed) return null;
            return verify(raw, null);
        }
    }

    /** Atomically verifies a candidate frame on a new socket during migration. */
    public Frame verifyCandidate(byte[] raw, String expectedType) throws IOException {
        synchronized (recvLock) {
            if (closed) throw new IOException("Channel closed");
            return verify(raw, expectedType);
        }
    }

    private Frame verify(byte[] raw, String expectedType) throws IOException {
        List<byte[]> outer = NetSec.decode(raw);
        if (outer.size() != 3) throw new AuthException("Malformed frame");
        byte[] hdrBytes = outer.get(0), ct = outer.get(1), rxTag = outer.get(2);

        List<byte[]> hdr = NetSec.decode(hdrBytes);
        if (hdr.size() != 5) throw new AuthException("Malformed header");
        String fid = NetSec.str(hdr.get(0)), fdir = NetSec.str(hdr.get(1)), type = NetSec.str(hdr.get(2));
        long seq = NetSec.i64(hdr.get(3));
        byte[] nonce = hdr.get(4);

        if (nonce.length != 16 || !id.equals(fid) || !recvDir.equals(fdir)) {
            throw new AuthException("Header ID/direction mismatch");
        }
        // Verify MAC before decrypting (Encrypt-then-MAC)
        byte[] expectedTag = NetSec.hmac(key, NetSec.encode("TAG", hdrBytes, ct));
        if (!NetSec.eq(expectedTag, rxTag)) {
            throw new AuthException("Invalid MAC tag");
        }
        if (seq != recvSeq) {
            throw new AuthException("Replay/out-of-order: got seq=" + seq + ", expected " + recvSeq);
        }
        if (expectedType != null && !expectedType.equals(type)) {
            throw new AuthException("Expected " + expectedType + ", got " + type);
        }
        byte[] plain = NetSec.xorMask(key, fid, fdir, seq, nonce, ct);
        recvSeq++;
        return new Frame(type, seq, plain);
    }

    /** Switches underlying TCP socket on MTD handover while retaining key and sequence counters. */
    public void switchSocket(Socket newSock, DataInputStream newIn, DataOutputStream newOut) {
        Socket old;
        synchronized (sendLock) {
            synchronized (recvLock) {
                old = this.socket;
                this.socket = newSock;
                this.in = newIn;
                this.out = newOut;
            }
        }
        if (old != null && old != newSock) {
            try { old.close(); } catch (IOException ignored) {}
        }
    }

    public void close() {
        closed = true;
        Socket s = socket;
        if (s != null) {
            try { s.close(); } catch (IOException ignored) {}
        }
        NetSec.wipe(key);
    }
}
