package org.linkja.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.linkja.core.crypto.Crypto;
import org.linkja.core.crypto.FakeCrypto;
import org.linkja.crypto.RsaResult;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.linkja.core.EncryptedHashFileMetadataValidationTest.passThroughCrypto;
import static org.linkja.core.EncryptedHashFileMetadataValidationTest.resourceFile;

/** Shows that EncryptedHashFileMetadata.write refuses each header that read refuses, before it writes a byte. */
class EncryptedHashFileMetadataWriteTest {
  private static final String SIGNATURE = "TESTSIG";
  private static final String TOO_LONG_ID = "1".repeat(EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH + 1);
  private static final String NO_COMPLETE_HEADER = "Unable to update the number of hash rows in the output file until "
    + "you have created the output file using write";

  private static EncryptedHashFileMetadata metadata(String siteId) {
    return new EncryptedHashFileMetadata(siteId, "P", 11, 0, new byte[32], SIGNATURE);
  }

  /** Writes metadata to memory, checks that this fails and writes nothing, and gives the error message. */
  private static String errorBeforeTheFirstByte(EncryptedHashFileMetadata metadata) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    File publicKey = resourceFile("public-test.key");
    LinkjaException error;
    try (BufferedOutputStream stream = new BufferedOutputStream(bytes)) {
      error = assertThrows(LinkjaException.class, () -> metadata.write(stream, publicKey, passThroughCrypto()));
    }
    assertEquals(0, bytes.size());
    return error.getMessage();
  }

  @ParameterizedTest
  @CsvSource(nullValues = "null", value = {
    "null, P, 11, 0, 32, TESTSIG, The site ID cannot be empty",
    "'', P, 11, 0, 32, TESTSIG, The site ID cannot be empty",
    "1, null, 11, 0, 32, TESTSIG, The project ID cannot be empty",
    "1, '', 11, 0, 32, TESTSIG, The project ID cannot be empty",
    "1, P, 0, 0, 32, TESTSIG, 'The number of hash columns must be at least 1, but is 0'",
    "1, P, -1, 0, 32, TESTSIG, 'The number of hash columns must be at least 1, but is -1'",
    "1, P, 11, -1, 32, TESTSIG, 'The number of hash rows cannot be negative, but is -1'",
    "1, P, 11, 0, 0, TESTSIG, The session key cannot be empty",
    "1, P, 11, 0, 32, null, The crypto signature cannot be empty",
    "1, P, 11, 0, 32, '', The crypto signature cannot be empty",
  })
  void write_rejectsAFieldThatReadRejects(String siteId, String projectId, int numHashColumns, long numHashRows,
    int sessionKeyLength, String cryptoSignature, String message) throws Exception {
    assertEquals(message, errorBeforeTheFirstByte(new EncryptedHashFileMetadata(siteId, projectId, numHashColumns,
      numHashRows, new byte[sessionKeyLength], cryptoSignature)));
  }

  @ParameterizedTest
  @ValueSource(ints = {-1, 0, 2})
  void write_rejectsAnUnknownMetadataVersion(int version) throws Exception {
    EncryptedHashFileMetadata metadata = metadata("1");
    metadata.setMetadataVersion(version);
    assertEquals("The metadata version must be 1, but is " + version, errorBeforeTheFirstByte(metadata));
  }

  @Test
  void write_rejectsAClearedSessionKey() throws Exception {
    EncryptedHashFileMetadata metadata = metadata("1");
    metadata.clearSessionKey();
    assertEquals("The session key cannot be empty", errorBeforeTheFirstByte(metadata));
  }

  @Test
  void write_writesNothingWhenAnIdIsTooLong() throws Exception {
    assertEquals("The site ID cannot exceed 1024 bytes, but is 1025", errorBeforeTheFirstByte(metadata(TOO_LONG_ID)));
  }

  @ParameterizedTest
  @CsvSource({"1, 0", "2147483647, 9223372036854775807"})
  void write_acceptsTheSmallestAndLargestCounts(int numHashColumns, long numHashRows) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (BufferedOutputStream stream = new BufferedOutputStream(bytes)) {
      new EncryptedHashFileMetadata("1", "P", numHashColumns, numHashRows, new byte[1], "S")
        .write(stream, resourceFile("public-test.key"), passThroughCrypto());
    }
    EncryptedHashFileMetadata read = EncryptedHashFileMetadata.read(
      new BufferedInputStream(new ByteArrayInputStream(bytes.toByteArray())), resourceFile("private-test.key"),
      passThroughCrypto());
    assertEquals(numHashColumns, read.getNumHashColumns());
    assertEquals(numHashRows, read.getNumHashRows());
  }

  /** Checks that writeUpdatedNumHashRows throws LinkjaException with this message and does not change the file. */
  private static void assertRowCountUpdateRefused(EncryptedHashFileMetadata metadata, Path file, String message)
    throws IOException {
    byte[] before = Files.readAllBytes(file);
    LinkjaException error = assertThrows(LinkjaException.class,
      () -> metadata.writeUpdatedNumHashRows(file.toFile()));
    assertEquals(message, error.getMessage());
    assertArrayEquals(before, Files.readAllBytes(file));
  }

  @Test
  void writeUpdatedNumHashRows_rejectsAFileAfterARefusedHeader(@TempDir Path folder) throws Exception {
    EncryptedHashFileMetadata metadata = metadata(TOO_LONG_ID);
    errorBeforeTheFirstByte(metadata);
    assertRowCountUpdateRefused(metadata, Files.write(folder.resolve("hashes.enc"), new byte[64]),
      NO_COMPLETE_HEADER);
  }

  @Test
  void writeUpdatedNumHashRows_rejectsAFileWithAnIncompleteEnvelope(@TempDir Path folder) throws Exception {
    Crypto failingCrypto = new FakeCrypto() {
      @Override
      public RsaResult rsaEncrypt(byte[] data, byte[] key) {
        return null;
      }
    };
    Path file = folder.resolve("hashes.enc");
    EncryptedHashFileMetadata metadata = metadata("1");
    // A complete header first, so that its row count position must not stay for the incomplete file.
    metadata.write(new BufferedOutputStream(new ByteArrayOutputStream()), resourceFile("public-test.key"),
      passThroughCrypto());
    try (BufferedOutputStream stream = new BufferedOutputStream(Files.newOutputStream(file))) {
      assertThrows(LinkjaException.class,
        () -> metadata.write(stream, resourceFile("public-test.key"), failingCrypto));
    }
    metadata.setNumHashRows(5);
    assertRowCountUpdateRefused(metadata, file, NO_COMPLETE_HEADER);
  }

  @Test
  void writeUpdatedNumHashRows_rejectsANegativeCount(@TempDir Path folder) throws Exception {
    Path file = folder.resolve("hashes.enc");
    EncryptedHashFileMetadata metadata = metadata("1");
    try (BufferedOutputStream stream = new BufferedOutputStream(Files.newOutputStream(file))) {
      metadata.write(stream, resourceFile("public-test.key"), passThroughCrypto());
    }
    metadata.setNumHashRows(-1);
    assertRowCountUpdateRefused(metadata, file, "The number of hash rows cannot be negative, but is -1");
  }
}
