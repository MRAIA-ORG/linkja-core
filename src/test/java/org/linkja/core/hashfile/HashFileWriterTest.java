package org.linkja.core.hashfile;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import com.sun.management.UnixOperatingSystemMXBean;
import org.linkja.core.EncryptedHashFileMetadata;
import org.linkja.core.LinkjaException;
import org.linkja.core.crypto.FakeCrypto;
import org.linkja.crypto.RsaResult;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Shows that HashFileWriter writes the same bytes as linkja-hashing 1.1.1 (ADR 0001). The reference file, its input
 * and the steps that made it are in src/test/resources/hashfile-v1 (see the README there).
 */
class HashFileWriterTest {
  private static final String SITE_ID = "1";
  private static final String PROJECT_ID = "Linkja Project";

  /**
   * FakeCrypto with the two changes the reference run made to the C library: a fixed session key (byte i is i) and a
   * predictable RSA lock ("LOCKED(" + data + ")"). Its secure hash and signature equal those of the reference build.
   */
  static class ReferenceCrypto extends FakeCrypto {
    @Override
    public byte[] generateKey(int length) {
      byte[] key = new byte[length];
      for (int index = 0; index < length; index++) {
        key[index] = (byte) index;
      }
      return key;
    }

    @Override
    public RsaResult rsaEncrypt(byte[] data, byte[] key) {
      byte[] start = "LOCKED(".getBytes(StandardCharsets.US_ASCII);
      byte[] locked = new byte[start.length + data.length + 1];
      System.arraycopy(start, 0, locked, 0, start.length);
      System.arraycopy(data, 0, locked, start.length, data.length);
      locked[locked.length - 1] = (byte) ')';
      RsaResult result = new RsaResult();
      result.data = locked;
      result.length = locked.length;
      return result;
    }

    /** Undoes rsaEncrypt: takes the data out of "LOCKED(" + data + ")". */
    @Override
    public RsaResult rsaDecrypt(byte[] data, byte[] key) {
      RsaResult result = new RsaResult();
      result.data = Arrays.copyOfRange(data, "LOCKED(".length(), data.length - 1);
      result.length = result.data.length;
      return result;
    }
  }

  /** Keeps the session key array that generateKey gives, and the first array that rsaEncrypt locks. */
  private static class CapturingCrypto extends ReferenceCrypto {
    byte[] generatedKey;
    byte[] lockedKey;

    @Override
    public byte[] generateKey(int length) {
      generatedKey = super.generateKey(length);
      return generatedKey;
    }

    @Override
    public RsaResult rsaEncrypt(byte[] data, byte[] key) {
      if (lockedKey == null) {
        lockedKey = data;
      }
      return super.rsaEncrypt(data, key);
    }
  }

  private static void assertZeroed(byte[] key) {
    assertArrayEquals(new byte[HashFileWriter.SESSION_KEY_LENGTH], key);
  }

  private static HashRule ruleNamed(String ruleName) {
    return Arrays.stream(HashRule.values()).filter(rule -> rule.ruleName().equals(ruleName)).findFirst().orElseThrow();
  }

  static Path resource(String name) throws Exception {
    return Path.of(HashFileWriterTest.class.getClassLoader().getResource(name).toURI());
  }

  @Test
  void write_givesTheBytesOfTheV1ReferenceFile(@TempDir Path folder) throws Exception {
    Path output = folder.resolve("hashes.enc");
    List<String> rows = Files.readAllLines(resource("hashfile-v1/plain-hash-values.csv"), StandardCharsets.US_ASCII);
    File publicKey = resource("public-test.key").toFile();

    // The first line names the rule of each column. Each value goes to the position of its rule in HashRule.
    String[] ruleNames = rows.get(0).split(",");
    try (HashFileWriter writer = new HashFileWriter(output, SITE_ID, PROJECT_ID, publicKey, new ReferenceCrypto())) {
      for (String row : rows.subList(1, rows.size())) {
        String[] columns = row.split(",", -1);
        String[] values = new String[HashRule.values().length];
        for (int column = 0; column < columns.length; column++) {
          values[ruleNamed(ruleNames[column]).ordinal()] = columns[column];
        }
        writer.writeRow(values);
      }
    }

    assertArrayEquals(Files.readAllBytes(resource("hashfile-v1/reference.enc")), Files.readAllBytes(output));
  }

  @Test
  void hashRules_areTheElevenRulesInFileOrder() {
    assertEquals(List.of("PIDHASH", "fnamelnamedobssn", "lnamefnamedobssn", "fnamelnamedob", "lnamefnamedob",
        "fnamelnameTdobssn", "fnamelnameTdob", "fname3lnamedobssn", "fname3lnamedob", "fnamelnamedobDssn",
        "fnamelnamedobYssn"),
      Arrays.stream(HashRule.values()).map(HashRule::ruleName).toList());
    assertEquals(List.of(false, true, true, false, false, true, false, true, false, true, true),
      Arrays.stream(HashRule.values()).map(HashRule::needsSsn).toList());
  }

  @Test
  void writeRow_rejectsARowWithoutElevenValues(@TempDir Path folder) throws Exception {
    File publicKey = resource("public-test.key").toFile();
    try (HashFileWriter writer = new HashFileWriter(folder.resolve("hashes.enc"), SITE_ID, PROJECT_ID, publicKey,
      new ReferenceCrypto())) {
      assertThrows(IllegalArgumentException.class, () -> writer.writeRow(new String[10]));
    }
  }

  /** Writes the given rows with ReferenceCrypto to a new file named name in folder, and gives its path. */
  static Path writeHashFile(Path folder, String name, String[]... rows) throws Exception {
    Path output = folder.resolve(name);
    try (HashFileWriter writer = new HashFileWriter(output, SITE_ID, PROJECT_ID, resource("public-test.key").toFile(),
      new ReferenceCrypto())) {
      for (String[] row : rows) {
        writer.writeRow(row);
      }
    }
    return output;
  }

  @ParameterizedTest
  @NullAndEmptySource
  void writeRow_rejectsAnEmptyPidhashWritesNothingForThatRowAndLetsTheCallerContinue(String pidhash, @TempDir Path folder)
    throws Exception {
    String[] row = new String[HashRule.values().length];
    Arrays.fill(row, "A");
    row[HashRule.PIDHASH.ordinal()] = pidhash;
    String[] validRow = new String[HashRule.values().length];
    Arrays.fill(validRow, "B");
    Path output = folder.resolve("hashes.enc");
    try (HashFileWriter writer = new HashFileWriter(output, SITE_ID, PROJECT_ID, resource("public-test.key").toFile(),
      new ReferenceCrypto())) {
      IllegalArgumentException error = assertThrows(IllegalArgumentException.class, () -> writer.writeRow(row));
      assertTrue(error.getMessage().contains("PIDHASH"), error.getMessage());
      writer.writeRow(validRow);
    }
    assertArrayEquals(Files.readAllBytes(writeHashFile(folder, "valid-row-only.enc", validRow)),
      Files.readAllBytes(output));
  }

  @Test
  void constructor_closesTheFileWhenItFails(@TempDir Path folder) throws Exception {
    String longSiteId = "1".repeat(EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1);
    long openFiles = openFileCount();
    assertThrows(LinkjaException.class, () -> new HashFileWriter(folder.resolve("hashes.enc"), longSiteId, PROJECT_ID,
      resource("public-test.key").toFile(), new ReferenceCrypto()));
    assertNoFileLeftOpen(openFiles);
  }

  @Test
  void constructor_closesTheFileWhenTheCryptoThrowsAnUncheckedError(@TempDir Path folder) throws Exception {
    FakeCrypto failingCrypto = new ReferenceCrypto() {
      @Override
      public RsaResult rsaEncrypt(byte[] data, byte[] key) {
        throw new IllegalStateException("rsaEncrypt failed");
      }
    };
    long openFiles = openFileCount();
    IllegalStateException error = assertThrows(IllegalStateException.class, () -> new HashFileWriter(
      folder.resolve("hashes.enc"), SITE_ID, PROJECT_ID, resource("public-test.key").toFile(), failingCrypto));
    assertEquals("rsaEncrypt failed", error.getMessage());
    assertNoFileLeftOpen(openFiles);
  }

  @Test
  void constructor_closesTheFileWhenTheCryptoThrowsAnError(@TempDir Path folder) throws Exception {
    FakeCrypto failingCrypto = new ReferenceCrypto() {
      @Override
      public RsaResult rsaEncrypt(byte[] data, byte[] key) {
        throw new UnsatisfiedLinkError("rsaEncrypt failed");
      }
    };
    long openFiles = openFileCount();
    assertThrows(UnsatisfiedLinkError.class, () -> new HashFileWriter(folder.resolve("hashes.enc"), SITE_ID,
      PROJECT_ID, resource("public-test.key").toFile(), failingCrypto));
    assertNoFileLeftOpen(openFiles);
  }

  @Test
  void closeAfterFailure_addsACloseErrorToTheFirstError() {
    IllegalStateException failure = new IllegalStateException("first");
    IOException closeError = new IOException("close failed");
    Closeable stream = () -> {
      throw closeError;
    };
    HashFileWriter.closeAfterFailure(stream, failure);
    assertArrayEquals(new Throwable[] {closeError}, failure.getSuppressed());
  }

  @Test
  void closeAfterFailure_addsAnUncheckedCloseErrorToTheFirstError() {
    IllegalStateException failure = new IllegalStateException("first");
    IllegalStateException closeError = new IllegalStateException("close failed");
    Closeable stream = () -> {
      throw closeError;
    };
    HashFileWriter.closeAfterFailure(stream, failure);
    assertArrayEquals(new Throwable[] {closeError}, failure.getSuppressed());
  }

  static void assertNoFileLeftOpen(long before) {
    assumeTrue(ManagementFactory.getOperatingSystemMXBean() instanceof UnixOperatingSystemMXBean, "no open file count");
    assertTrue(before >= 0, "open file count is " + before);
    assertEquals(before, openFileCount());
  }

  /**
   * The number of files this JVM has open, or -1 on a JVM that cannot count them (e.g. on Windows). There,
   * assertNoFileLeftOpen skips the test.
   */
  static long openFileCount() {
    OperatingSystemMXBean bean = ManagementFactory.getOperatingSystemMXBean();
    return bean instanceof UnixOperatingSystemMXBean unix ? unix.getOpenFileDescriptorCount() : -1;
  }

  @Test
  void writeRow_writesANullValueThatIsNotPidhashAs64ZeroBytes(@TempDir Path folder) throws Exception {
    String[] row = new String[HashRule.values().length];
    row[HashRule.PIDHASH.ordinal()] = "A";
    Path output = folder.resolve("hashes.enc");
    try (HashFileWriter writer = new HashFileWriter(output, SITE_ID, PROJECT_ID, resource("public-test.key").toFile(),
      new ReferenceCrypto())) {
      writer.writeRow(row);
    }
    byte[] bytes = Files.readAllBytes(output);
    int rowStart = (int) Files.size(writeHashFile(folder, "no-rows.enc"));
    int hashLength = 64;
    assertEquals(rowStart + HashRule.values().length * hashLength, bytes.length);
    byte[] afterPidhash = Arrays.copyOfRange(bytes, rowStart + hashLength, bytes.length);
    assertArrayEquals(new byte[afterPidhash.length], afterPidhash);
  }

  @Test
  void constructor_deletesPartialFileWhenPublicKeyIsMissingAndAllowsRetry(@TempDir Path folder) throws Exception {
    Path output = folder.resolve("hashes.enc");
    File missingKey = folder.resolve("missing-public.key").toFile();

    assertThrows(NoSuchFileException.class,
      () -> new HashFileWriter(output, SITE_ID, PROJECT_ID, missingKey, new ReferenceCrypto()));
    assertFalse(Files.exists(output));

    try (HashFileWriter writer = new HashFileWriter(output, SITE_ID, PROJECT_ID, resource("public-test.key").toFile(),
      new ReferenceCrypto())) {
      // A second run on the same path succeeds because the failed constructor removed the partial file.
    }
    assertTrue(Files.exists(output));
  }

  @Test
  void constructor_deletesPartialFileWhenPublicKeyIsNullAndAllowsRetry(@TempDir Path folder) throws Exception {
    Path output = folder.resolve("hashes.enc");

    assertThrows(NullPointerException.class,
      () -> new HashFileWriter(output, SITE_ID, PROJECT_ID, null, new ReferenceCrypto()));
    assertFalse(Files.exists(output));

    try (HashFileWriter writer = new HashFileWriter(output, SITE_ID, PROJECT_ID, resource("public-test.key").toFile(),
      new ReferenceCrypto())) {
      // A second run on the same path succeeds because the failed constructor removed the partial file.
    }
    assertTrue(Files.exists(output));
  }

  @ParameterizedTest
  @CsvSource({"'', Linkja Project, site ID", "1, '', project ID"})
  void constructor_rejectsAnEmptyIdAndLeavesNoFile(String siteId, String projectId, String field, @TempDir Path folder)
    throws Exception {
    Path output = folder.resolve("hashes.enc");
    File publicKey = resource("public-test.key").toFile();
    LinkjaException error = assertThrows(LinkjaException.class,
      () -> new HashFileWriter(output, siteId, projectId, publicKey, new ReferenceCrypto()));
    assertEquals(String.format("The %s cannot be empty", field), error.getMessage());
    assertFalse(Files.exists(output));
  }

  @Test
  void constructor_leavesPreExistingOutputFileUntouched(@TempDir Path folder) throws Exception {
    Path output = folder.resolve("existing.enc");
    byte[] originalContent = "existing hash file content".getBytes(StandardCharsets.US_ASCII);
    Files.write(output, originalContent);

    CapturingCrypto crypto = new CapturingCrypto();
    assertThrows(FileAlreadyExistsException.class,
      () -> new HashFileWriter(output, SITE_ID, PROJECT_ID, resource("public-test.key").toFile(), crypto));
    assertArrayEquals(originalContent, Files.readAllBytes(output));
    assertZeroed(crypto.generatedKey);
  }

  @Test
  void close_zeroesBothSessionKeyArrays(@TempDir Path folder) throws Exception {
    CapturingCrypto crypto = new CapturingCrypto();
    new HashFileWriter(folder.resolve("hashes.enc"), SITE_ID, PROJECT_ID, resource("public-test.key").toFile(),
      crypto).close();
    assertZeroed(crypto.generatedKey);
    assertZeroed(crypto.lockedKey);
  }

  @Test
  void close_zeroesBothSessionKeyArraysWhenTheRowCountCannotBeWritten(@TempDir Path folder) throws Exception {
    CapturingCrypto crypto = new CapturingCrypto();
    Path output = folder.resolve("hashes.enc");
    HashFileWriter writer = new HashFileWriter(output, SITE_ID, PROJECT_ID, resource("public-test.key").toFile(),
      crypto);
    // A folder at the output path stops close from opening the file again.
    Files.delete(output);
    Files.createDirectory(output);
    assertThrows(IOException.class, writer::close);
    assertZeroed(crypto.generatedKey);
    assertZeroed(crypto.lockedKey);
  }

  @Test
  void constructor_zeroesBothSessionKeyArraysWhenRsaEncryptFails(@TempDir Path folder) throws Exception {
    CapturingCrypto crypto = new CapturingCrypto() {
      @Override
      public RsaResult rsaEncrypt(byte[] data, byte[] key) {
        super.rsaEncrypt(data, key);
        throw new IllegalStateException("rsaEncrypt failed");
      }
    };
    Path output = folder.resolve("hashes.enc");
    assertThrows(IllegalStateException.class, () -> new HashFileWriter(output, SITE_ID, PROJECT_ID,
      resource("public-test.key").toFile(), crypto));
    assertZeroed(crypto.generatedKey);
    assertZeroed(crypto.lockedKey);
    assertFalse(Files.exists(output));
  }
}
