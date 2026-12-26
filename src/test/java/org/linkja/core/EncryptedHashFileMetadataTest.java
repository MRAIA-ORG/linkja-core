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
    return new FakeCrypto() {
      @Override
      public RsaResult rsaEncrypt(byte[] data, byte[] key) {
        RsaResult result = new RsaResult();
        result.data = data.clone();
        result.length = data.length;
        return result;
      }

      @Override
      public RsaResult rsaDecrypt(byte[] data, byte[] key) {
        if (returnNullOnDecrypt) {
          return null;
        }
        RsaResult result = new RsaResult();
        result.data = data.clone();
        result.length = data.length;
        return result;
      }
    };
  }

  private static void assertPassphraseDecryptError(File encryptedPrivateKey) throws Exception {
    byte[] sessionKey = AesEncryptParameters.generate(32, 16, 128).getKey();
    String cryptoSignature = "ABCDABCDABCDABCDABCDABCDABCDABCD";
    File publicKeyFile = new File(EncryptedHashFileMetadataTest.class.getClassLoader().getResource("public-test.key").toURI());
    byte[] validFileBytes = writeMetadataBytes(sessionKey, cryptoSignature, publicKeyFile, passThroughCrypto(false));
    BufferedInputStream inputStream = new BufferedInputStream(new ByteArrayInputStream(validFileBytes));

    LinkjaException error = assertThrows(LinkjaException.class,
      () -> EncryptedHashFileMetadata.read(inputStream, encryptedPrivateKey, passThroughCrypto(true)));
    assertEquals(
      "Cannot decrypt the session key in the hash file envelope. "
        + "This private key is passphrase-protected (prompted twice: once for the session key and once for the crypto signature). "
        + "The passphrase can be wrong or not entered. "
        + "The private key must also be the 2048-bit RSA key in PEM format that matches this file, or the file can be damaged.",
      error.getMessage());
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
