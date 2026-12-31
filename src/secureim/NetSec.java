package secureim;

import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Shared protocol constants, canonical framing, allowed cryptographic primitives,
 * and pre-provisioned RSA key helpers.
 *
 * Allowed primitives only: RSA (SHA256withRSA), 2048-bit DH (RFC 3526 Group 14),
 * HMAC-SHA-256, and java.util.Random (standard PRNG; no CSPRNG, AES, or TLS).
 */
public final class NetSec {
    private NetSec() {}

    // Protocol constants
    public static final String VERSION = "SIM-1.0";
    public static final String GROUP_ID = "MODP-2048-RFC3526-G14";
    public static final String SERVER_ID = "IM-SERVER";
    public static final int MAX_FRAME = 65536;

    // Timeouts & MTD defaults (ms / sec)
    public static final int HANDSHAKE_TIMEOUT = 10_000;
    public static final int INVITE_TIMEOUT = 30_000;
    public static final int SETUP_TIMEOUT = 20_000;
    public static final int MIGRATE_TIMEOUT = 10_000;
    public static final int UNEXPECTED_LIMIT = 20;
    public static final int INVALID_HS_LIMIT = 5;
    public static final long RISK_WINDOW_MS = 5_000;
    public static final long COOLDOWN_MS = 30_000;

    // RFC 3526 Group 14 safe prime: p = 2q + 1, g = 2 of order q
    public static final BigInteger DH_P = new BigInteger(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);
    public static final BigInteger DH_Q = DH_P.subtract(BigInteger.ONE).shiftRight(1);
    public static final BigInteger DH_G = BigInteger.valueOf(2);
    public static final int DH_BYTES = 256;

    // Standard PRNG (no SecureRandom/CSPRNG per project rules)
    private static final Random PRNG = new Random(
        System.nanoTime() ^ (System.currentTimeMillis() * 0x9E3779B97F4A7C15L));

    public static synchronized byte[] randBytes(int n) {
        byte[] b = new byte[n];
        PRNG.nextBytes(b);
        return b;
    }

    public static synchronized int randInt(int bound) {
        return PRNG.nextInt(bound);
    }

    public static String randId(String prefix) {
        return prefix + "-" + toHex(randBytes(8), 8);
    }

    // ---- Bounded TCP framing & canonical length-prefixed encoding E(...) ----

    public static void writeFrame(DataOutputStream out, byte[] data) throws IOException {
        if (data.length > MAX_FRAME) throw new IOException("Oversized frame: " + data.length);
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }

    public static byte[] readFrame(DataInputStream in) throws IOException {
        int len;
        try {
            len = in.readInt();
        } catch (EOFException e) {
            return null;
        }
        if (len < 0 || len > MAX_FRAME) throw new IOException("Invalid frame size: " + len);
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    public static byte[] encode(Object... fields) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeInt(fields.length);
            for (Object f : fields) {
                byte[] b = toBytes(f);
                dos.writeInt(b.length);
                dos.write(b);
            }
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static List<byte[]> decode(byte[] raw) throws IOException {
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(raw));
        int n = dis.readInt();
        if (n < 0 || n > 128) throw new IOException("Bad field count: " + n);
        List<byte[]> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            int len = dis.readInt();
            if (len < 0 || len > MAX_FRAME) throw new IOException("Bad field length: " + len);
            byte[] b = new byte[len];
            dis.readFully(b);
            out.add(b);
        }
        if (dis.available() != 0) throw new IOException("Trailing bytes in record");
        return out;
    }

    private static byte[] toBytes(Object f) {
        if (f instanceof byte[] b) return b;
        if (f instanceof String s) return s.getBytes(StandardCharsets.UTF_8);
        if (f instanceof Integer v) return new byte[] {
            (byte)(v >>> 24), (byte)(v >>> 16), (byte)(v >>> 8), (byte)(int)v };
        if (f instanceof Long v) return new byte[] {
            (byte)(v >>> 56), (byte)(v >>> 48), (byte)(v >>> 40), (byte)(v >>> 32),
            (byte)(v >>> 24), (byte)(v >>> 16), (byte)(v >>> 8), (byte)(long)v };
        if (f instanceof BigInteger bi) return bigIntBytes(bi, DH_BYTES);
        throw new IllegalArgumentException("Unsupported type: " + f);
    }

    public static String str(byte[] b) { return new String(b, StandardCharsets.UTF_8); }

    public static int i32(byte[] b) throws IOException {
        if (b.length != 4) throw new IOException("Expected 4-byte int");
        return ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16) | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
    }

    public static long i64(byte[] b) throws IOException {
        if (b.length != 8) throw new IOException("Expected 8-byte long");
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[i] & 0xFFL);
        return v;
    }

    public static BigInteger bigInt(byte[] b) throws IOException {
        if (b.length == 0 || b.length > DH_BYTES + 1) throw new IOException("Bad BigInteger length");
        return new BigInteger(1, b);
    }

    public static byte[] bigIntBytes(BigInteger bi, int fixedLen) {
        byte[] raw = bi.toByteArray();
        int off = (raw.length > 1 && raw[0] == 0) ? 1 : 0;
        int len = raw.length - off;
        if (len > fixedLen) return Arrays.copyOfRange(raw, off, raw.length);
        byte[] out = new byte[fixedLen];
        System.arraycopy(raw, off, out, fixedLen - len, len);
        return out;
    }

    public static String toHex(byte[] data, int max) {
        int n = Math.min(data.length, max);
        StringBuilder sb = new StringBuilder(n * 2);
        for (int i = 0; i < n; i++) sb.append(String.format("%02x", data[i]));
        if (data.length > max) sb.append("...(").append(data.length).append("B)");
        return sb.toString();
    }

    // ---- Diffie-Hellman, RSA signatures, HMAC-SHA-256, and XOR mask ----

    public static BigInteger dhPrivate() {
        byte[] b = randBytes(32);
        b[0] |= (byte) 0x80;
        return new BigInteger(1, b).mod(DH_Q.subtract(BigInteger.TWO)).add(BigInteger.TWO);
    }

    public static BigInteger dhPublic(BigInteger priv) {
        return DH_G.modPow(priv, DH_P);
    }

    public static boolean isValidDh(BigInteger pub) {
        return pub != null
            && pub.compareTo(BigInteger.TWO) >= 0
            && pub.compareTo(DH_P.subtract(BigInteger.TWO)) <= 0
            && pub.modPow(DH_Q, DH_P).equals(BigInteger.ONE);
    }

    public static byte[] deriveKey(BigInteger peerPub, BigInteger priv, byte[] transcript) {
        byte[] z = bigIntBytes(peerPub.modPow(priv, DH_P), DH_BYTES);
        byte[] key = hmac(z, encode("SESSION-KEY", transcript));
        wipe(z);
        return key;
    }

    public static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean eq(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    public static byte[] rsaSign(PrivateKey sk, String label, byte[] transcript) {
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(sk);
            sig.update(encode(label, transcript));
            return sig.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean rsaVerify(PublicKey pk, String label, byte[] transcript, byte[] sigBytes) {
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(pk);
            sig.update(encode(label, transcript));
            return sig.verify(sigBytes);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Confidentiality via HMAC-SHA-256 XOR keystream:
     *   B_i = MAC_K("MASK", id, dir, seq, nonce, i)
     */
    public static byte[] xorMask(byte[] key, String id, String dir, long seq, byte[] nonce, byte[] data) {
        byte[] out = new byte[data.length];
        for (int off = 0, blk = 0; off < data.length; blk++) {
            byte[] mask = hmac(key, encode("MASK", id, dir, seq, nonce, blk));
            int len = Math.min(mask.length, data.length - off);
            for (int j = 0; j < len; j++) out[off + j] = (byte)(data[off + j] ^ mask[j]);
            off += len;
        }
        return out;
    }

    public static void wipe(byte[] b) {
        if (b != null) Arrays.fill(b, (byte) 0);
    }

    // ---- Provisioned RSA key storage & offline generator ----

    public static PublicKey loadPublicKey(Path path) throws IOException {
        try {
            byte[] der = Base64.getDecoder().decode(Files.readString(path).replaceAll("\\s+", ""));
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new IOException("Bad public key: " + path, e);
        }
    }

    public static PrivateKey loadPrivateKey(Path keysDir, String name) throws IOException {
        try {
            Path p = keysDir.resolve("private").resolve(name + ".key");
            byte[] der = Base64.getDecoder().decode(Files.readString(p).replaceAll("\\s+", ""));
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new IOException("Bad private key: " + name, e);
        }
    }

    public static Map<String, PublicKey> loadUserDirectory(Path keysDir) throws IOException {
        Map<String, PublicKey> map = new HashMap<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(keysDir.resolve("public"), "*.pub")) {
            for (Path p : ds) {
                String name = p.getFileName().toString().replaceFirst("\\.pub$", "");
                if (!name.equals("server")) map.put(name, loadPublicKey(p));
            }
        }
        return Collections.unmodifiableMap(map);
    }

    public static void provisionKeys(Path keysDir, List<String> users) throws Exception {
        Files.createDirectories(keysDir.resolve("public"));
        Files.createDirectories(keysDir.resolve("private"));
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);

        List<String> all = new ArrayList<>();
        all.add("server");
        all.addAll(users);
        for (String name : all) {
            KeyPair kp = kpg.generateKeyPair();
            saveKey(keysDir.resolve("public").resolve(name + ".pub"), kp.getPublic().getEncoded());
            saveKey(keysDir.resolve("private").resolve(name + ".key"), kp.getPrivate().getEncoded());
        }
        // Unregistered attacker key (private only)
        saveKey(keysDir.resolve("private").resolve("eve.key"), kpg.generateKeyPair().getPrivate().getEncoded());
        System.out.println("Provisioned RSA-2048 keys in " + keysDir.toAbsolutePath() + " for: " + users);
    }

    private static void saveKey(Path path, byte[] der) throws IOException {
        String b64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        Files.writeString(path, b64 + "\n", StandardCharsets.UTF_8);
    }

    public static void main(String[] args) throws Exception {
        Path dir = args.length > 0 ? Path.of(args[0]) : Path.of("keys");
        List<String> users = args.length > 1
            ? Arrays.asList(Arrays.copyOfRange(args, 1, args.length))
            : List.of("alice", "bob", "charlie", "dave");
        provisionKeys(dir, users);
    }
}
