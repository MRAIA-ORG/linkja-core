package org.linkja.core;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMEncryptor;
import org.bouncycastle.openssl.PKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.bouncycastle.operator.OutputEncryptor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.linkja.core.crypto.AesEncryptParameters;
import org.linkja.core.crypto.Crypto;
import org.linkja.core.crypto.FakeCrypto;
import org.linkja.crypto.RsaResult;

import java.io.*;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class EncryptedHashFileMetadataTest {

    @Test
    void write_invalidSiteLength() throws URISyntaxException, IOException, LinkjaException {
      ClassLoader classLoader = getClass().getClassLoader();
      byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();

      // Initialize and write to memory the bytes for our metadata
      ByteArrayOutputStream byteStream = new ByteArrayOutputStream();
      BufferedOutputStream outputStream = new BufferedOutputStream(byteStream);
      String siteId = new String(new char[EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1]).replace("\0", "a");
      EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata(siteId, "Test", 10, 1000, sessionKey, "ABCDEFG");
      assertThrows(LinkjaException.class, () -> metadata.write(outputStream, null));
    }

    @Test
    void write_invalidProjectLength() throws URISyntaxException, IOException, LinkjaException {
      ClassLoader classLoader = getClass().getClassLoader();
      byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();

      // Initialize and write to memory the bytes for our metadata
      ByteArrayOutputStream byteStream = new ByteArrayOutputStream();
      BufferedOutputStream outputStream = new BufferedOutputStream(byteStream);
      String projectId = new String(new char[EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1]).replace("\0", "b");
      EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata("Test", projectId, 10, 1000, sessionKey, "ABCDEFG");
      assertThrows(LinkjaException.class, () -> metadata.write(outputStream, null));
    }

    @Test
    void write_read_fullCycle() throws URISyntaxException, IOException, LinkjaException {
      ClassLoader classLoader = getClass().getClassLoader();
      byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();
      String cryptoSignature = "ABCDABCDABCDABCDABCDABCDABCDABCD";

      // Initialize and write to memory the bytes for our metadata
      ByteArrayOutputStream byteStream = new ByteArrayOutputStream();
      BufferedOutputStream outputStream = new BufferedOutputStream(byteStream);
      EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata("Test", "1234", 10, (Integer.MAX_VALUE * 10L), sessionKey, cryptoSignature);
      File publicKeyFile = new File(classLoader.getResource("public-test.key").toURI());
      metadata.write(outputStream, publicKeyFile);
      outputStream.flush();
      outputStream.close();
      byteStream.close();
      byte[] data = byteStream.toByteArray();


      // Now read those bytes back to a new metadata object
      ByteArrayInputStream byteInStream = new ByteArrayInputStream(data);
      BufferedInputStream inputStream = new BufferedInputStream(byteInStream);
      File privateKeyFile = new File(classLoader.getResource("private-test.key").toURI());
      EncryptedHashFileMetadata readMetadata = EncryptedHashFileMetadata.read(inputStream, privateKeyFile);

      assertEquals(metadata.getMetadataVersion(), readMetadata.getMetadataVersion());
      assertEquals(metadata.getSiteId(), readMetadata.getSiteId());
      assertEquals(metadata.getProjectId(), readMetadata.getProjectId());
      assertEquals(metadata.getNumHashColumns(), readMetadata.getNumHashColumns());
      assertEquals(metadata.getCryptoSignature(), readMetadata.getCryptoSignature());
      assertTrue(Arrays.equals(metadata.getSessionKey(), readMetadata.getSessionKey()));

      inputStream.close();
      byteInStream.close();
    }

  @Test
  void writeUpdatedNumHashRows() throws URISyntaxException, IOException, LinkjaException {
    ClassLoader classLoader = getClass().getClassLoader();
    byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();
    String cryptoSignature = "ABCDABCDABCDABCDABCDABCDABCDABCD";

    // Initialize and write to memory the bytes for our metadata
    File file = File.createTempFile("writeUpdatedNumHashRows", ".bin");
    file.deleteOnExit();
    FileOutputStream fileStream = new FileOutputStream(file);
    BufferedOutputStream outputStream = new BufferedOutputStream(fileStream);
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata("Test", "1234", 10, 0, sessionKey, cryptoSignature);
    File publicKeyFile = new File(classLoader.getResource("public-test.key").toURI());
    metadata.write(outputStream, publicKeyFile);
    outputStream.flush();
    outputStream.close();
    fileStream.close();

    long updatedNumHashRows = 51230439;
    metadata.setNumHashRows(updatedNumHashRows);
    metadata.writeUpdatedNumHashRows(file);


    // Now read those bytes back to a new metadata object
    FileInputStream fileInputStream = new FileInputStream(file);
    BufferedInputStream inputStream = new BufferedInputStream(fileInputStream);
    File privateKeyFile = new File(classLoader.getResource("private-test.key").toURI());
    EncryptedHashFileMetadata readMetadata = EncryptedHashFileMetadata.read(inputStream, privateKeyFile);

    assertEquals(updatedNumHashRows, readMetadata.getNumHashRows());

    assertEquals(metadata.getMetadataVersion(), readMetadata.getMetadataVersion());
    assertEquals(metadata.getSiteId(), readMetadata.getSiteId());
    assertEquals(metadata.getProjectId(), readMetadata.getProjectId());
    assertEquals(metadata.getNumHashColumns(), readMetadata.getNumHashColumns());
    assertEquals(metadata.getCryptoSignature(), readMetadata.getCryptoSignature());
    assertTrue(Arrays.equals(metadata.getSessionKey(), readMetadata.getSessionKey()));

    inputStream.close();
    fileInputStream.close();
  }

  private static KeyPair generateRsaKeyPair(int keySizeBits) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(keySizeBits);
    return generator.generateKeyPair();
  }

  private static File writePem(Path file, Object pemObject) throws IOException {
    try (JcaPEMWriter writer = new JcaPEMWriter(Files.newBufferedWriter(file, StandardCharsets.US_ASCII))) {
      writer.writeObject(pemObject);
    }
    return file.toFile();
  }

  @Test
  void write_rejects1024BitPublicKey(@TempDir Path folder) throws Exception {
    byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata(
      "Test", "1234", 10, 1000, sessionKey, "ABCDABCDABCDABCDABCDABCDABCDABCD");
    File smallPublicKey = writePem(folder.resolve("public-1024.key"), generateRsaKeyPair(1024).getPublic());
    BufferedOutputStream outputStream = new BufferedOutputStream(new ByteArrayOutputStream());

    // Uses the native library because FakeCrypto throws IllegalStateException and never returns null.
    LinkjaException error = assertThrows(LinkjaException.class, () -> metadata.write(outputStream, smallPublicKey));
    assertEquals(
      "Cannot encrypt the hash file envelope. The public key must be a 2048-bit RSA key in PEM format.",
      error.getMessage());
  }

  @Test
  void read_rejectsDifferent2048BitPrivateKey(@TempDir Path folder) throws Exception {
    ClassLoader classLoader = getClass().getClassLoader();
    byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();
    String cryptoSignature = "ABCDABCDABCDABCDABCDABCDABCDABCD";

    ByteArrayOutputStream byteStream = new ByteArrayOutputStream();
    BufferedOutputStream outputStream = new BufferedOutputStream(byteStream);
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata(
      "Test", "1234", 10, 1000, sessionKey, cryptoSignature);
    File publicKeyFile = new File(classLoader.getResource("public-test.key").toURI());
    metadata.write(outputStream, publicKeyFile);
    outputStream.flush();
    byte[] validFileBytes = byteStream.toByteArray();

    KeyPair otherKeyPair = generateRsaKeyPair(2048);
    File otherPrivateKey = writePem(folder.resolve("other-private-2048.key"), otherKeyPair.getPrivate());
    BufferedInputStream inputStream = new BufferedInputStream(new ByteArrayInputStream(validFileBytes));

    // Uses the native library because FakeCrypto throws IllegalStateException and never returns null.
    LinkjaException error = assertThrows(LinkjaException.class,
      () -> EncryptedHashFileMetadata.read(inputStream, otherPrivateKey));
    assertEquals(
      "Cannot decrypt the session key in the hash file envelope. "
        + "The private key must be the 2048-bit RSA key in PEM format that matches this file, or the file can be damaged.",
      error.getMessage());
  }

  private static byte[] writeMetadataBytes(byte[] sessionKey, String cryptoSignature, File publicKeyFile, Crypto crypto)
    throws IOException, LinkjaException {
    ByteArrayOutputStream byteStream = new ByteArrayOutputStream();
    BufferedOutputStream outputStream = new BufferedOutputStream(byteStream);
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata(
      "Test", "1234", 10, 1000, sessionKey, cryptoSignature);
    metadata.write(outputStream, publicKeyFile, crypto);
    outputStream.flush();
    return byteStream.toByteArray();
  }

  private static final BouncyCastleProvider BC_PROVIDER = new BouncyCastleProvider();

  private static File writeEncryptedPkcs8PrivateKey(Path file, KeyPair keyPair) throws Exception {
    OutputEncryptor encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.AES_256_CBC)
      .setProvider(BC_PROVIDER)
      .setPassword("secret".toCharArray())
      .build();
    writePem(file, new JcaPKCS8Generator(keyPair.getPrivate(), encryptor));
    assertTrue(Files.readString(file, StandardCharsets.US_ASCII).contains("BEGIN ENCRYPTED PRIVATE KEY"));
    return file.toFile();
  }

  private static File writeEncryptedTraditionalPrivateKey(Path file, KeyPair keyPair) throws Exception {
    PEMEncryptor encryptor = new JcePEMEncryptorBuilder("AES-256-CBC")
      .setProvider(BC_PROVIDER)
      .build("secret".toCharArray());
    try (JcaPEMWriter writer = new JcaPEMWriter(Files.newBufferedWriter(file, StandardCharsets.US_ASCII))) {
      writer.writeObject(keyPair.getPrivate(), encryptor);
    }
    assertTrue(Files.readString(file, StandardCharsets.US_ASCII).contains("Proc-Type: 4,ENCRYPTED"));
    return file.toFile();
  }

  private static Crypto passThroughCrypto(boolean returnNullOnDecrypt) {
    return passThroughCryptoFailingAfter(returnNullOnDecrypt ? 0 : Integer.MAX_VALUE);
  }

  private static Crypto passThroughCryptoFailingAfter(int succeedingDecrypts) {
    return new FakeCrypto() {
      private int decryptCalls = 0;

      @Override
      public RsaResult rsaEncrypt(byte[] data, byte[] key) {
        RsaResult result = new RsaResult();
        result.data = data.clone();
        result.length = data.length;
        return result;
      }

      @Override
      public RsaResult rsaDecrypt(byte[] data, byte[] key) {
        if (decryptCalls >= succeedingDecrypts) {
          return null;
        }
        decryptCalls++;
        RsaResult result = new RsaResult();
        result.data = data.clone();
        result.length = data.length;
        return result;
      }
    };
  }

  private static String expectedPassphraseError(String elementName) {
    return String.format(
      "Cannot decrypt the %s in the hash file envelope. "
        + "This private key is passphrase-protected. "
        + "The passphrase is asked two times: once for the session key and once for the crypto signature. "
        + "The passphrase can be wrong or not entered. "
        + "The private key must also be the 2048-bit RSA key in PEM format that matches this file, or the file can be damaged.",
      elementName);
  }

  private static String expectedPlainKeyError(String elementName) {
    return String.format(
      "Cannot decrypt the %s in the hash file envelope. "
        + "The private key must be the 2048-bit RSA key in PEM format that matches this file, or the file can be damaged.",
      elementName);
  }

  private static LinkjaException readExpectingError(File privateKey, Crypto decryptCrypto) throws Exception {
    byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();
    String cryptoSignature = "ABCDABCDABCDABCDABCDABCDABCDABCD";
    File publicKeyFile = new File(EncryptedHashFileMetadataTest.class.getClassLoader().getResource("public-test.key").toURI());
    byte[] validFileBytes = writeMetadataBytes(sessionKey, cryptoSignature, publicKeyFile, passThroughCrypto(false));
    BufferedInputStream inputStream = new BufferedInputStream(new ByteArrayInputStream(validFileBytes));

    return assertThrows(LinkjaException.class,
      () -> EncryptedHashFileMetadata.read(inputStream, privateKey, decryptCrypto));
  }

  private static void assertPassphraseDecryptError(File encryptedPrivateKey) throws Exception {
    LinkjaException error = readExpectingError(encryptedPrivateKey, passThroughCrypto(true));
    assertEquals(expectedPassphraseError("session key"), error.getMessage());
  }

  private static void assertPlainKeyDecryptError(File plainPrivateKey) throws Exception {
    LinkjaException error = readExpectingError(plainPrivateKey, passThroughCrypto(true));
    assertEquals(expectedPlainKeyError("session key"), error.getMessage());
  }

  @Test
  void read_explainsPassphraseWhenPkcs8EncryptedKeyDecryptReturnsNull(@TempDir Path folder) throws Exception {
    File encryptedKey = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-encrypted.key"), generateRsaKeyPair(2048));
    assertPassphraseDecryptError(encryptedKey);
  }

  @Test
  void read_explainsPassphraseWhenTraditionalPemEncryptedKeyDecryptReturnsNull(@TempDir Path folder) throws Exception {
    File encryptedKey = writeEncryptedTraditionalPrivateKey(
      folder.resolve("traditional-encrypted.key"), generateRsaKeyPair(2048));
    assertPassphraseDecryptError(encryptedKey);
  }

  @Test
  void read_namesCryptoSignatureWhenSecondDecryptReturnsNull(@TempDir Path folder) throws Exception {
    KeyPair keyPair = generateRsaKeyPair(2048);
    File encryptedKey = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-encrypted.key"), keyPair);
    File plainKey = writePem(folder.resolve("plain.key"), keyPair.getPrivate());

    LinkjaException encryptedError = readExpectingError(encryptedKey, passThroughCryptoFailingAfter(1));
    assertEquals(expectedPassphraseError("crypto signature"), encryptedError.getMessage());

    LinkjaException plainError = readExpectingError(plainKey, passThroughCryptoFailingAfter(1));
    assertEquals(expectedPlainKeyError("crypto signature"), plainError.getMessage());
  }

  @Test
  void read_matchesTraditionalPemProcTypeWhitespaceVariants(@TempDir Path folder) throws Exception {
    File baseKey = writeEncryptedTraditionalPrivateKey(
      folder.resolve("base-traditional.key"), generateRsaKeyPair(2048));
    String basePem = Files.readString(baseKey.toPath(), StandardCharsets.US_ASCII);

    String[] acceptedHeaders = {
      "Proc-Type: 4, ENCRYPTED",
      "Proc-Type:4,ENCRYPTED",
      "Proc-Type:  4,ENCRYPTED",
      "Proc-Type:\t4,\tENCRYPTED"
    };
    for (int i = 0; i < acceptedHeaders.length; i++) {
      Path variantPath = folder.resolve("proc-type-accepted-" + i + ".key");
      Files.writeString(variantPath,
        basePem.replace("Proc-Type: 4,ENCRYPTED", acceptedHeaders[i]),
        StandardCharsets.US_ASCII);
      assertPassphraseDecryptError(variantPath.toFile());
    }

    Path rejectedPath = folder.resolve("proc-type-space-before-comma.key");
    Files.writeString(rejectedPath,
      basePem.replace("Proc-Type: 4,ENCRYPTED", "Proc-Type: 4 ,ENCRYPTED"),
      StandardCharsets.US_ASCII);
    assertPlainKeyDecryptError(rejectedPath.toFile());
  }

  @Test
  void read_explainsPassphraseForEncryptedKeysWithCrlfLineEndings(@TempDir Path folder) throws Exception {
    KeyPair keyPair = generateRsaKeyPair(2048);
    File pkcs8Key = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-lf.key"), keyPair);
    File traditionalKey = writeEncryptedTraditionalPrivateKey(folder.resolve("traditional-lf.key"), keyPair);

    String pkcs8Crlf = Files.readString(pkcs8Key.toPath(), StandardCharsets.US_ASCII)
      .replace("\r\n", "\n")
      .replace("\n", "\r\n");
    Path pkcs8CrlfPath = folder.resolve("pkcs8-crlf.key");
    Files.writeString(pkcs8CrlfPath, pkcs8Crlf, StandardCharsets.US_ASCII);
    assertPassphraseDecryptError(pkcs8CrlfPath.toFile());

    String traditionalCrlf = Files.readString(traditionalKey.toPath(), StandardCharsets.US_ASCII)
      .replace("Proc-Type: 4,ENCRYPTED", "Proc-Type: 4, ENCRYPTED")
      .replace("\r\n", "\n")
      .replace("\n", "\r\n");
    Path traditionalCrlfPath = folder.resolve("traditional-crlf.key");
    Files.writeString(traditionalCrlfPath, traditionalCrlf, StandardCharsets.US_ASCII);
    assertPassphraseDecryptError(traditionalCrlfPath.toFile());
  }

  @Test
  void read_ignoresEncryptedMarkersInNonHeaderLinesAbovePlainKey(@TempDir Path folder) throws Exception {
    File basePlainKey = writePem(folder.resolve("plain-base.key"), generateRsaKeyPair(2048).getPrivate());
    String plainPem = Files.readString(basePlainKey.toPath(), StandardCharsets.US_ASCII);

    String[] commentLines = {
      "# was BEGIN ENCRYPTED PRIVATE KEY\n",
      "# Proc-Type: 4,ENCRYPTED\n",
      "# Proc-Type: 4, ENCRYPTED\n"
    };
    for (int i = 0; i < commentLines.length; i++) {
      Path commentedPath = folder.resolve("plain-with-comment-" + i + ".key");
      Files.writeString(commentedPath, commentLines[i] + plainPem, StandardCharsets.US_ASCII);
      assertPlainKeyDecryptError(commentedPath.toFile());
    }
  }

  @Test
  void read_succeedsWithPassphraseProtectedKeysWhenCryptoDecrypts(@TempDir Path folder) throws Exception {
    byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();
    String cryptoSignature = "ABCDABCDABCDABCDABCDABCDABCDABCD";
    File publicKeyFile = new File(getClass().getClassLoader().getResource("public-test.key").toURI());
    Crypto workingCrypto = passThroughCrypto(false);
    byte[] validFileBytes = writeMetadataBytes(sessionKey, cryptoSignature, publicKeyFile, workingCrypto);
    KeyPair keyPair = generateRsaKeyPair(2048);

    File pkcs8Key = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-encrypted.key"), keyPair);
    File traditionalKey = writeEncryptedTraditionalPrivateKey(folder.resolve("traditional-encrypted.key"), keyPair);

    for (File keyFile : new File[] {pkcs8Key, traditionalKey}) {
      BufferedInputStream inputStream = new BufferedInputStream(new ByteArrayInputStream(validFileBytes));
      EncryptedHashFileMetadata readMetadata = EncryptedHashFileMetadata.read(inputStream, keyFile, workingCrypto);
      assertArrayEquals(sessionKey, readMetadata.getSessionKey());
      assertEquals(cryptoSignature, readMetadata.getCryptoSignature());
    }
  }
}
