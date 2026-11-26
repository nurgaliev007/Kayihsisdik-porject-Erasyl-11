
import java.util.*;
import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.time.LocalDateTime;
import java.util.Base64;

// ===================== MAIN =====================

public class Main {

    private static final Scanner sc = new Scanner(System.in);

    private static final KeyGenerator generator =
            new RSAKeyGenerator();

    private static final PemKeyStore store =
            new PemKeyStore();

    private static final SignatureService service =
            new SignatureService();

    private static final DocumentProcessor processor =
            new RsaDocumentProcessor(service);

    private static final OperationHistory history =
            new OperationHistory(new CsvStorage("history.csv"));

    private static KeyPair pair;

    public static void main(String[] args) {

        System.out.println("================================");
        System.out.println(" ЭЛЕКТРОНДЫҚ ҚОЛТАҢБА ЖҮЙЕСІ");
        System.out.println("================================");

        try {
            pair = store.load();

            if (pair != null) {
                System.out.println("Сақталған кілттер жүктелді.");
            }
        } catch (Exception e) {
            System.out.println("Кілттерді жүктеу қатесі: "
                    + e.getMessage());
        }

        while (true) {

            showMenu();

            int choice = readInt("Таңдау: ");

            try {
                switch (choice) {

                    case 1:
                        generateKeys();
                        break;

                    case 2:
                        signDocument();
                        break;

                    case 3:
                        verifyDocument();
                        break;

                    case 4:
                        showHistory();
                        break;

                    case 5:
                        showKeyStatus();
                        break;

                    case 0:
                        System.out.println("Бағдарлама аяқталды.");
                        sc.close();
                        return;

                    default:
                        System.out.println("Қате таңдау!");
                }

            } catch (Exception e) {
                System.out.println("Қате: " + e.getMessage());
            }
        }
    }

    private static void showMenu() {

        System.out.println("\n----------- МӘЗІР -----------");
        System.out.println("1. RSA-2048 кілттерін жасау");
        System.out.println("2. Құжатқа қол қою");
        System.out.println("3. Қолтаңбаны тексеру");
        System.out.println("4. Операциялар тарихы");
        System.out.println("5. Кілттер жағдайы");
        System.out.println("0. Шығу");
        System.out.println("-----------------------------");
    }

    private static void generateKeys() throws Exception {

        pair = generator.generateKeyPair();

        store.save(pair);

        history.add("RSA-2048 кілттері жасалды");

        System.out.println("Кілттер сәтті жасалды!");
        System.out.println("Файлдар: keys/private.pem");
        System.out.println("Файлдар: keys/public.pem");
    }

    private static void signDocument() throws Exception {

        if (pair == null) {
            System.out.println("Алдымен кілт жасаңыз!");
            return;
        }

        System.out.println("\nҚұжат мәтінін енгізіңіз:");
        String text = sc.nextLine();

        if (text.isBlank()) {
            System.out.println("Құжат бос болмауы керек!");
            return;
        }

        byte[] data = text.getBytes(StandardCharsets.UTF_8);

        Signature sign = processor.sign(
                data,
                pair.getPrivateKey()
        );

        Files.write(
                Paths.get("document.txt"),
                data
        );

        Files.write(
                Paths.get("signature.txt"),
                sign.getValue()
        );

        history.add("Құжатқа қол қойылды");

        System.out.println("Құжатқа қол қойылды!");
        System.out.println("Құжат: document.txt");
        System.out.println("Қолтаңба: signature.txt");
    }

    private static void verifyDocument() throws Exception {

        if (pair == null) {
            System.out.println("Алдымен кілт жасаңыз!");
            return;
        }

        Path document = Paths.get("document.txt");
        Path signature = Paths.get("signature.txt");

        if (!Files.exists(document)
                || !Files.exists(signature)) {

            System.out.println("Құжат немесе қолтаңба табылмады!");
            return;
        }

        byte[] data = Files.readAllBytes(document);
        byte[] value = Files.readAllBytes(signature);

        Signature sign = new Signature(data, value);

        boolean result = processor.verify(
                sign,
                pair.getPublicKey()
        );

        if (result) {
            System.out.println("Қолтаңба дұрыс!");
            history.add("Қолтаңба дұрыс деп тексерілді");
        } else {
            System.out.println("Қолтаңба қате!");
            history.add("Қолтаңба қате деп анықталды");
        }
    }

    private static void showHistory() throws Exception {

        System.out.println("\n------- ОПЕРАЦИЯЛАР ТАРИХЫ -------");

        List<String> records = history.getAll();

        if (records.isEmpty()) {
            System.out.println("Тарих әлі бос.");
            return;
        }

        for (String record : records) {
            System.out.println(record);
        }
    }

    private static void showKeyStatus() {

        System.out.println("\n------- КІЛТТЕР ЖАҒДАЙЫ -------");

        if (pair == null) {
            System.out.println("Кілттер жасалмаған.");
        } else {
            System.out.println("Ашық кілт: бар");
            System.out.println("Жабық кілт: бар");
            System.out.println("Алгоритм: RSA-2048");
            System.out.println("Хэш: SHA-256");
        }
    }

    private static int readInt(String message) {

        while (true) {
            System.out.print(message);

            try {
                return Integer.parseInt(sc.nextLine());
            } catch (NumberFormatException e) {
                System.out.println("Сан енгізіңіз!");
            }
        }
    }
}

// ===================== KEY GENERATOR =====================

interface KeyGenerator {

    KeyPair generateKeyPair() throws Exception;
}

class RSAKeyGenerator implements KeyGenerator {

    @Override
    public KeyPair generateKeyPair() throws Exception {

        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("RSA");

        generator.initialize(2048);

        java.security.KeyPair keys =
                generator.generateKeyPair();

        return new KeyPair(
                keys.getPublic(),
                keys.getPrivate()
        );
    }
}

// ===================== KEY PAIR =====================

class KeyPair {

    private final PublicKey publicKey;
    private final PrivateKey privateKey;

    public KeyPair(PublicKey publicKey,
                   PrivateKey privateKey) {

        this.publicKey = publicKey;
        this.privateKey = privateKey;
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }
}

// ===================== PEM KEY STORE =====================

class PemKeyStore {

    private final Path directory = Paths.get("keys");

    public void save(KeyPair pair) throws Exception {

        Files.createDirectories(directory);

        String privatePem = toPem(
                "PRIVATE KEY",
                pair.getPrivateKey().getEncoded()
        );

        String publicPem = toPem(
                "PUBLIC KEY",
                pair.getPublicKey().getEncoded()
        );

        Files.writeString(
                directory.resolve("private.pem"),
                privatePem,
                StandardCharsets.US_ASCII
        );

        Files.writeString(
                directory.resolve("public.pem"),
                publicPem,
                StandardCharsets.US_ASCII
        );
    }

    public KeyPair load() throws Exception {

        Path privateFile = directory.resolve("private.pem");
        Path publicFile = directory.resolve("public.pem");

        if (!Files.exists(privateFile)
                || !Files.exists(publicFile)) {
            return null;
        }

        byte[] privateBytes = fromPem(
                Files.readString(privateFile),
                "PRIVATE KEY"
        );

        byte[] publicBytes = fromPem(
                Files.readString(publicFile),
                "PUBLIC KEY"
        );

        KeyFactory factory = KeyFactory.getInstance("RSA");

        PrivateKey privateKey = factory.generatePrivate(
                new PKCS8EncodedKeySpec(privateBytes)
        );

        PublicKey publicKey = factory.generatePublic(
                new X509EncodedKeySpec(publicBytes)
        );

        return new KeyPair(publicKey, privateKey);
    }

    private String toPem(String type, byte[] data) {

        String encoded = Base64.getMimeEncoder(
                64,
                new byte[]{'\n'}
        ).encodeToString(data);

        return "-----BEGIN " + type + "-----\n"
                + encoded
                + "\n-----END " + type + "-----\n";
    }

    private byte[] fromPem(String pem, String type) {

        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";

        String content = pem
                .replace(begin, "")
                .replace(end, "")
                .replaceAll("\\s", "");

        return Base64.getDecoder().decode(content);
    }
}

// ===================== DOCUMENT PROCESSOR =====================

abstract class DocumentProcessor {

    public abstract Signature sign(
            byte[] data,
            PrivateKey key
    ) throws Exception;

    public abstract boolean verify(
            Signature signature,
            PublicKey key
    ) throws Exception;
}

class RsaDocumentProcessor extends DocumentProcessor {

    private final SignatureService service;

    public RsaDocumentProcessor(SignatureService service) {
        this.service = service;
    }

    @Override
    public Signature sign(
            byte[] data,
            PrivateKey key
    ) throws Exception {

        return service.sign(data, key);
    }

    @Override
    public boolean verify(
            Signature signature,
            PublicKey key
    ) throws Exception {

        return service.verify(signature, key);
    }
}

// ===================== SIGNATURE SERVICE =====================

class SignatureService {

    public Signature sign(
            byte[] data,
            PrivateKey key
    ) throws Exception {

        java.security.Signature signer =
                java.security.Signature.getInstance(
                        "SHA256withRSA"
                );

        signer.initSign(key);
        signer.update(data);

        byte[] value = signer.sign();

        return new Signature(data, value);
    }

    public boolean verify(
            Signature signature,
            PublicKey key
    ) throws Exception {

        java.security.Signature verifier =
                java.security.Signature.getInstance(
                        "SHA256withRSA"
                );

        verifier.initVerify(key);
        verifier.update(signature.getData());

        return verifier.verify(signature.getValue());
    }
}

// ===================== SIGNATURE MODEL =====================

class Signature {

    private final byte[] data;
    private final byte[] value;

    public Signature(byte[] data, byte[] value) {

        this.data = Arrays.copyOf(data, data.length);
        this.value = Arrays.copyOf(value, value.length);
    }

    public byte[] getData() {
        return Arrays.copyOf(data, data.length);
    }

    public byte[] getValue() {
        return Arrays.copyOf(value, value.length);
    }
}

// ===================== OPERATION HISTORY =====================

class OperationHistory {

    private final CsvStorage storage;

    public OperationHistory(CsvStorage storage) {
        this.storage = storage;
    }

    public void add(String text) throws Exception {

        String record =
                LocalDateTime.now() + "," + text;

        storage.save(record);
    }

    public List<String> getAll() throws Exception {

        return storage.load();
    }
}

// ===================== CSV STORAGE =====================

class CsvStorage {

    private final String file;

    public CsvStorage(String file) {
        this.file = file;
    }

    public void save(String text) throws Exception {

        Files.writeString(
                Paths.get(file),
                text + System.lineSeparator(),
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        );
    }

    public List<String> load() throws Exception {

        Path path = Paths.get(file);

        if (!Files.exists(path)) {
            return new ArrayList<>();
        }

        return Files.readAllLines(
                path,
                StandardCharsets.UTF_8
        );
    }
}
