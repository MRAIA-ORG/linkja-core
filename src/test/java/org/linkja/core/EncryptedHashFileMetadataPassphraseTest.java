package org.linkja.core;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMEncryptor;
import org.bouncycastle.openssl.PKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.bouncycastle.operator.OutputEncryptor;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.linkja.core.crypto.AesEncryptParameters;
import org.linkja.core.crypto.Crypto;
import org.linkja.core.crypto.FakeCrypto;
import org.linkja.crypto.RsaResult;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.linkja.core.EncryptedHashFileMetadataTest.generateRsaKeyPair;
import static org.linkja.core.EncryptedHashFileMetadataTest.writePem;

class EncryptedHashFileMetadataPassphraseTest {
  private static final BouncyCastleProvider BC_PROVIDER = new BouncyCastleProvider();
  private static final String PEM_BOUNDARY = "-----";
  private static final String PKCS8_ENCRYPTED_KEY_HEADER =
    PEM_BOUNDARY + "BEGIN ENCRYPTED PRIVATE KEY" + PEM_BOUNDARY;
  private static KeyPair testKeyPair;

  @BeforeAll
  static void setUpKeyPair() throws Exception {
    testKeyPair = generateRsaKeyPair(2048);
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

  private static byte[] concat(byte[] first, byte[] second) {
    byte[] combined = new byte[first.length + second.length];
    System.arraycopy(first, 0, combined, 0, first.length);
    System.arraycopy(second, 0, combined, first.length, second.length);
    return combined;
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
    File publicKeyFile = new File(
      EncryptedHashFileMetadataPassphraseTest.class.getClassLoader().getResource("public-test.key").toURI());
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
    File encryptedKey = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-encrypted.key"), testKeyPair);
    assertPassphraseDecryptError(encryptedKey);
  }

  @Test
  void read_explainsPassphraseWhenTraditionalPemEncryptedKeyDecryptReturnsNull(@TempDir Path folder) throws Exception {
    File encryptedKey = writeEncryptedTraditionalPrivateKey(
      folder.resolve("traditional-encrypted.key"), testKeyPair);
    assertPassphraseDecryptError(encryptedKey);
  }

  @Test
  void read_namesCryptoSignatureWhenSecondDecryptReturnsNull(@TempDir Path folder) throws Exception {
    File encryptedKey = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-encrypted.key"), testKeyPair);
    File plainKey = writePem(folder.resolve("plain.key"), testKeyPair.getPrivate());

    LinkjaException encryptedError = readExpectingError(encryptedKey, passThroughCryptoFailingAfter(1));
    assertEquals(expectedPassphraseError("crypto signature"), encryptedError.getMessage());

    LinkjaException plainError = readExpectingError(plainKey, passThroughCryptoFailingAfter(1));
    assertEquals(expectedPlainKeyError("crypto signature"), plainError.getMessage());
  }

  @Test
  void read_matchesTraditionalPemProcTypeWhitespaceVariants(@TempDir Path folder) throws Exception {
    File baseKey = writeEncryptedTraditionalPrivateKey(
      folder.resolve("base-traditional.key"), testKeyPair);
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
    File pkcs8Key = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-lf.key"), testKeyPair);
    File traditionalKey = writeEncryptedTraditionalPrivateKey(folder.resolve("traditional-lf.key"), testKeyPair);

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
  void read_explainsPassphraseForHeadersWithTrailingWhitespace(@TempDir Path folder) throws Exception {
    File pkcs8Key = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-base.key"), testKeyPair);
    File traditionalKey = writeEncryptedTraditionalPrivateKey(folder.resolve("traditional-base.key"), testKeyPair);
    String pkcs8Pem = Files.readString(pkcs8Key.toPath(), StandardCharsets.US_ASCII);
    String traditionalPem = Files.readString(traditionalKey.toPath(), StandardCharsets.US_ASCII);

    Path pkcs8TrailingSpace = folder.resolve("pkcs8-trailing-space.key");
    Files.writeString(pkcs8TrailingSpace,
      pkcs8Pem.replace(PKCS8_ENCRYPTED_KEY_HEADER, PKCS8_ENCRYPTED_KEY_HEADER + " "),
      StandardCharsets.US_ASCII);
    assertPassphraseDecryptError(pkcs8TrailingSpace.toFile());

    Path pkcs8TrailingTab = folder.resolve("pkcs8-trailing-tab.key");
    Files.writeString(pkcs8TrailingTab,
      pkcs8Pem.replace(PKCS8_ENCRYPTED_KEY_HEADER, PKCS8_ENCRYPTED_KEY_HEADER + "\t"),
      StandardCharsets.US_ASCII);
    assertPassphraseDecryptError(pkcs8TrailingTab.toFile());

    Path traditionalTrailingSpace = folder.resolve("traditional-trailing-space.key");
    Files.writeString(traditionalTrailingSpace,
      traditionalPem.replace("Proc-Type: 4,ENCRYPTED", "Proc-Type: 4,ENCRYPTED "),
      StandardCharsets.US_ASCII);
    assertPassphraseDecryptError(traditionalTrailingSpace.toFile());

    Path traditionalTrailingTab = folder.resolve("traditional-trailing-tab.key");
    Files.writeString(traditionalTrailingTab,
      traditionalPem.replace("Proc-Type: 4,ENCRYPTED", "Proc-Type: 4,ENCRYPTED\t"),
      StandardCharsets.US_ASCII);
    assertPassphraseDecryptError(traditionalTrailingTab.toFile());
  }

  @Test
  void read_explainsPassphraseForEncryptedKeysWithUtf8Bom(@TempDir Path folder) throws Exception {
    File pkcs8Key = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-no-bom.key"), testKeyPair);
    File traditionalKey = writeEncryptedTraditionalPrivateKey(folder.resolve("traditional-no-bom.key"), testKeyPair);
    byte[] utf8Bom = new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};

    Path pkcs8BomPath = folder.resolve("pkcs8-bom.key");
    Files.write(pkcs8BomPath, concat(utf8Bom, Files.readAllBytes(pkcs8Key.toPath())));
    assertPassphraseDecryptError(pkcs8BomPath.toFile());

    Path traditionalBomPath = folder.resolve("traditional-bom.key");
    Files.write(traditionalBomPath, concat(utf8Bom, Files.readAllBytes(traditionalKey.toPath())));
    assertPassphraseDecryptError(traditionalBomPath.toFile());
  }

  @Test
  void read_ignoresEncryptedMarkersInNonHeaderLinesAbovePlainKey(@TempDir Path folder) throws Exception {
    File basePlainKey = writePem(folder.resolve("plain-base.key"), testKeyPair.getPrivate());
    String plainPem = Files.readString(basePlainKey.toPath(), StandardCharsets.US_ASCII);

    String[] commentLines = {
      "# was BEGIN ENCRYPTED PRIVATE KEY\n",
      "# " + PKCS8_ENCRYPTED_KEY_HEADER + "\n",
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

    File pkcs8Key = writeEncryptedPkcs8PrivateKey(folder.resolve("pkcs8-encrypted.key"), testKeyPair);
    File traditionalKey = writeEncryptedTraditionalPrivateKey(folder.resolve("traditional-encrypted.key"), testKeyPair);

    for (File keyFile : new File[] {pkcs8Key, traditionalKey}) {
      BufferedInputStream inputStream = new BufferedInputStream(new ByteArrayInputStream(validFileBytes));
      EncryptedHashFileMetadata readMetadata = EncryptedHashFileMetadata.read(inputStream, keyFile, workingCrypto);
      assertArrayEquals(sessionKey, readMetadata.getSessionKey());
      assertEquals(cryptoSignature, readMetadata.getCryptoSignature());
    }
  }
}
