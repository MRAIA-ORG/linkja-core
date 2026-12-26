package org.linkja.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.core.FileHelperTest.ChunkedZeroAvailableInputStream;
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
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class EncryptedHashFileMetadataValidationTest {
  private static final byte[] SESSION_KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
  private static final String SIGNATURE = "TESTSIG";

  private static Crypto passThroughCrypto() {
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
        RsaResult result = new RsaResult();
        result.data = data.clone();
        result.length = data.length;
        return result;
      }
    };
  }

  private static File resourceFile(String name) throws Exception {
    return new File(EncryptedHashFileMetadataValidationTest.class.getClassLoader().getResource(name).toURI());
  }

  /**
   * Builds raw header and envelope bytes with optional length overrides. The session key and crypto signature each
   * have a plaintext size field in the header and a block length field in the envelope. Only the envelope block
   * length drives byte array allocation in readByteArrayFromStream.
   */
  private static byte[] buildHeaderBytes(
    int version,
    Integer siteIdLengthOverride,
    Integer projectIdLengthOverride,
    int numHashColumns,
    long numHashRows,
    int sessionKeySize,
    int cryptoSignatureSize,
    Integer sessionKeyEnvelopeBlockLengthOverride,
    Integer cryptoSignatureEnvelopeBlockLengthOverride
  ) throws IOException {
    ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
    BufferedOutputStream out = new BufferedOutputStream(byteOut);
    byte[] siteBytes = "1".getBytes(StandardCharsets.US_ASCII);
    byte[] projectBytes = "P".getBytes(StandardCharsets.US_ASCII);
    byte[] sigBytes = SIGNATURE.getBytes(StandardCharsets.US_ASCII);

    out.write("-----BEGIN LINKJA HEADER-----\n".getBytes(StandardCharsets.US_ASCII));
    FileHelper.writeInt(out, version);
    out.write('\n');

    FileHelper.writeInt(out, siteIdLengthOverride != null ? siteIdLengthOverride : siteBytes.length);
    out.write(siteBytes);
    FileHelper.writeInt(out, projectIdLengthOverride != null ? projectIdLengthOverride : projectBytes.length);
    out.write(projectBytes);
    FileHelper.writeInt(out, numHashColumns);
    FileHelper.writeLong(out, numHashRows);
    out.write('\n');

    FileHelper.writeInt(out, sessionKeySize);
    FileHelper.writeInt(out, cryptoSignatureSize);
    out.write('\n');
    out.write("-----END LINKJA HEADER-----\n".getBytes(StandardCharsets.US_ASCII));
    out.write("-----BEGIN LINKJA ENVELOPE-----\n".getBytes(StandardCharsets.US_ASCII));

    FileHelper.writeInt(out,
      sessionKeyEnvelopeBlockLengthOverride != null ? sessionKeyEnvelopeBlockLengthOverride : SESSION_KEY.length);
    out.write(SESSION_KEY);
    int sigBlockLen = cryptoSignatureEnvelopeBlockLengthOverride != null
      ? cryptoSignatureEnvelopeBlockLengthOverride : sigBytes.length;
    FileHelper.writeInt(out, sigBlockLen);
    out.write(sigBytes);
    out.write("-----END LINKJA ENVELOPE-----\n".getBytes(StandardCharsets.US_ASCII));
    out.flush();
    return byteOut.toByteArray();
  }

  private static LinkjaException readExpectingError(byte[] headerBytes) throws Exception {
    BufferedInputStream in = new BufferedInputStream(new ByteArrayInputStream(headerBytes));
    return assertThrows(LinkjaException.class,
      () -> EncryptedHashFileMetadata.read(in, resourceFile("private-test.key"), passThroughCrypto()));
  }

  // Fail-first tests

  @ParameterizedTest
  @ValueSource(ints = {EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1, Integer.MAX_VALUE})
  void read_rejectsOversizedSiteIdLength(int badLength) throws Exception {
    byte[] bytes = buildHeaderBytes(1, badLength, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
    assertEquals("Invalid site ID length (too long) in header", readExpectingError(bytes).getMessage());
  }

  @ParameterizedTest
  @ValueSource(ints = {EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1, Integer.MAX_VALUE})
  void read_rejectsOversizedProjectIdLength(int badLength) throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, badLength, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
    assertEquals("Invalid project ID length (too long) in header", readExpectingError(bytes).getMessage());
  }

  @ParameterizedTest
  @ValueSource(ints = {EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1, Integer.MAX_VALUE})
  void read_rejectsOversizedSessionKeyEnvelopeBlockLength(int badLength) throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), badLength, null);
    assertEquals("Invalid session key length (too long) in header", readExpectingError(bytes).getMessage());
  }

  @ParameterizedTest
  @ValueSource(ints = {EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1, Integer.MAX_VALUE})
  void read_rejectsOversizedCryptoSignatureEnvelopeBlockLength(int badLength) throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, badLength);
    assertEquals("Invalid crypto signature length (too long) in header", readExpectingError(bytes).getMessage());
  }

  @Test
  void read_succeedsOnChunkedStreamWithZeroAvailable() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    BufferedOutputStream bufferedOut = new BufferedOutputStream(out);
    EncryptedHashFileMetadata written = new EncryptedHashFileMetadata(
      "site-1", "project-1", 11, 42L, SESSION_KEY, SIGNATURE);
    written.write(bufferedOut, resourceFile("public-test.key"), passThroughCrypto());
    bufferedOut.flush();

    BufferedInputStream in = new BufferedInputStream(
      new ChunkedZeroAvailableInputStream(new ByteArrayInputStream(out.toByteArray())), 4);
    EncryptedHashFileMetadata read = EncryptedHashFileMetadata.read(
      in, resourceFile("private-test.key"), passThroughCrypto());

    assertEquals("site-1", read.getSiteId());
    assertEquals("project-1", read.getProjectId());
    assertEquals(11, read.getNumHashColumns());
    assertEquals(42L, read.getNumHashRows());
    assertArrayEquals(SESSION_KEY, read.getSessionKey());
    assertEquals(SIGNATURE, read.getCryptoSignature());
  }

  // Coverage tests for current header error paths

  @Test
  void writeUpdatedNumHashRows_rejectsCallBeforeWrite(@TempDir Path folder) {
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata();
    LinkjaException error = assertThrows(LinkjaException.class,
      () -> metadata.writeUpdatedNumHashRows(folder.resolve("unused.enc").toFile()));
    assertEquals(
      "Unable to update the number of hash rows in the output file until you have created the output file using write",
      error.getMessage());
  }

  @Test
  void read_rejectsUnknownMetadataVersion() throws Exception {
    byte[] bytes = buildHeaderBytes(2, null, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
    assertEquals("Unknown version (2) of metadata header format", readExpectingError(bytes).getMessage());
  }

  @ParameterizedTest
  @ValueSource(ints = {0, -1})
  void read_rejectsNonPositiveNumHashColumns(int badColumns) throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, null, badColumns, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
    assertEquals(
      String.format("Invalid number of hash values in header - there must be at least one, but found %d", badColumns),
      readExpectingError(bytes).getMessage());
  }

  @Test
  void read_rejectsNegativeNumHashRows() throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, null, 11, -1L, SESSION_KEY.length, SIGNATURE.length(), null, null);
    assertEquals("Invalid number of hash rows in header - found -1", readExpectingError(bytes).getMessage());
  }

  @ParameterizedTest
  @ValueSource(ints = {0, -1})
  void read_rejectsNonPositiveSessionKeySize(int badSize) throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, null, 11, 0, badSize, SIGNATURE.length(), null, null);
    assertEquals("Invalid session key length (too short) in header", readExpectingError(bytes).getMessage());
  }

  @ParameterizedTest
  @ValueSource(ints = {0, -1})
  void read_rejectsNonPositiveCryptoSignatureSize(int badSize) throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, null, 11, 0, SESSION_KEY.length, badSize, null, null);
    assertEquals("Invalid crypto signature size (too short) in header", readExpectingError(bytes).getMessage());
  }

  @Test
  void read_acceptsMaximumLengthIds() throws Exception {
    String maxSite = "S".repeat(EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH);
    String maxProject = "P".repeat(EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    BufferedOutputStream bufferedOut = new BufferedOutputStream(out);
    EncryptedHashFileMetadata written = new EncryptedHashFileMetadata(
      maxSite, maxProject, 11, 0L, SESSION_KEY, SIGNATURE);
    written.write(bufferedOut, resourceFile("public-test.key"), passThroughCrypto());
    bufferedOut.flush();

    BufferedInputStream in = new BufferedInputStream(new ByteArrayInputStream(out.toByteArray()));
    EncryptedHashFileMetadata read = EncryptedHashFileMetadata.read(
      in, resourceFile("private-test.key"), passThroughCrypto());
    assertEquals(maxSite, read.getSiteId());
    assertEquals(maxProject, read.getProjectId());
  }

  @ParameterizedTest
  @ValueSource(ints = {0, -1})
  void read_rejectsNonPositiveSiteIdLength(int badLength) throws Exception {
    byte[] bytes = buildHeaderBytes(1, badLength, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
    assertEquals("Invalid site ID length (too short) in header", readExpectingError(bytes).getMessage());
  }

  @Test
  void read_rejectsShortSiteIdData() throws Exception {
    byte[] bytes = buildHeaderBytes(1, 10, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
    // Keep the start block, version, and site ID length (39 bytes) plus 3 bytes of the 10-byte site ID.
    byte[] truncated = Arrays.copyOf(bytes, 42);
    assertEquals("Invalid site ID in header", readExpectingError(truncated).getMessage());
  }

  @Test
  void read_rejectsMissingBlockDelimiter() throws Exception {
    byte[] bytes = buildHeaderBytes(1, null, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
    // Offset 34 is the newline delimiter right after the 4-byte metadataVersion field.
    bytes[34] = 'X';
    assertEquals("Missing or invalid delimiter after metadata version", readExpectingError(bytes).getMessage());
  }

  @Test
  void read_rejectsDecryptedSessionKeyLengthMismatch() throws Exception {
    // Plaintext sessionKeySize in the header does not allocate. A mismatch is rejected after decryption.
    byte[] bytes = buildHeaderBytes(1, null, null, 11, 0, Integer.MAX_VALUE, SIGNATURE.length(), null, null);
    assertEquals("The session key was corrupted and could not be read from the header",
      readExpectingError(bytes).getMessage());
  }

  // Sensitive key arrays are overwritten with zero bytes

  /** Passes data through, keeps the private key and decrypted arrays, and can fail one decrypt call. */
  private static final class CapturingCrypto extends FakeCrypto {
    private final int failingCall;
    private final List<byte[]> decrypted = new ArrayList<>();
    private byte[] privateKey;

    /** failingCall is the 1-based rsaDecrypt call that gives null, or 0 for no failure. */
    private CapturingCrypto(int failingCall) {
      this.failingCall = failingCall;
    }

    @Override
    public RsaResult rsaDecrypt(byte[] data, byte[] key) {
      privateKey = key;
      if (decrypted.size() + 1 == failingCall) {
        return null;
      }
      RsaResult result = passThroughCrypto().rsaDecrypt(data, key);
      decrypted.add(result.data);
      return result;
    }
  }

  private static EncryptedHashFileMetadata read(byte[] headerBytes, Crypto crypto) throws Exception {
    BufferedInputStream in = new BufferedInputStream(new ByteArrayInputStream(headerBytes));
    return EncryptedHashFileMetadata.read(in, resourceFile("private-test.key"), crypto);
  }

  private static byte[] validHeaderBytes() throws IOException {
    return buildHeaderBytes(1, null, null, 11, 0, SESSION_KEY.length, SIGNATURE.length(), null, null);
  }

  private static void assertZeroed(byte[] bytes) {
    assertArrayEquals(new byte[bytes.length], bytes);
  }

  @Test
  void read_zeroesThePrivateKeyBytesOnSuccess() throws Exception {
    CapturingCrypto crypto = new CapturingCrypto(0);
    EncryptedHashFileMetadata metadata = read(validHeaderBytes(), crypto);
    assertZeroed(crypto.privateKey);
    assertArrayEquals(SESSION_KEY, metadata.getSessionKey());
  }

  @ParameterizedTest
  @ValueSource(ints = {1, 2})
  void read_zeroesThePrivateKeyBytesWhenADecryptFails(int failingCall) throws Exception {
    CapturingCrypto crypto = new CapturingCrypto(failingCall);
    assertThrows(LinkjaException.class, () -> read(validHeaderBytes(), crypto));
    assertZeroed(crypto.privateKey);
  }

  @Test
  void read_zeroesTheSessionKeyWhenTheSecondDecryptFails() throws Exception {
    CapturingCrypto crypto = new CapturingCrypto(2);
    assertThrows(LinkjaException.class, () -> read(validHeaderBytes(), crypto));
    assertZeroed(crypto.decrypted.get(0));
  }

  @Test
  void read_zeroesTheSessionKeyWhenTheEnvelopeEndIsCut() throws Exception {
    CapturingCrypto crypto = new CapturingCrypto(0);
    byte[] bytes = validHeaderBytes();
    assertThrows(LinkjaException.class, () -> read(Arrays.copyOf(bytes, bytes.length - 2), crypto));
    assertZeroed(crypto.decrypted.get(0));
  }

  @Test
  void read_zeroesTheDecryptedDataWhenItsLengthIsWrong() throws Exception {
    CapturingCrypto crypto = new CapturingCrypto(0);
    byte[] bytes = buildHeaderBytes(1, null, null, 11, 0, SESSION_KEY.length + 1, SIGNATURE.length(), null, null);
    assertThrows(LinkjaException.class, () -> read(bytes, crypto));
    assertZeroed(crypto.decrypted.get(0));
  }

  @Test
  void clearSessionKey_zeroesTheArrayAndCanRunTwice() {
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata();
    byte[] key = SESSION_KEY.clone();
    metadata.setSessionKey(key);
    metadata.clearSessionKey();
    metadata.clearSessionKey();
    assertZeroed(key);
    assertNull(metadata.getSessionKey());
  }
}
