package org.linkja.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class EncryptedHashFileMetadataWriteTest {
  private static ByteArrayOutputStream tryWrite(EncryptedHashFileMetadata metadata) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    BufferedOutputStream out = new BufferedOutputStream(bytes);
    metadata.write(out, EncryptedHashFileMetadataValidationTest.resourceFile("public-test.key"),
      EncryptedHashFileMetadataValidationTest.passThroughCrypto());
    out.flush();
    return bytes;
  }

  @ParameterizedTest
  @CsvSource(delimiter = ';', nullValues = "NULL", value = {
    "'';P;11;0;32;SIG;The site ID cannot be empty",
    "NULL;P;11;0;32;SIG;The site ID cannot be empty",
    "1;'';11;0;32;SIG;The project ID cannot be empty",
    "1;NULL;11;0;32;SIG;The project ID cannot be empty",
    "1;P;0;0;32;SIG;The number of hash columns must be at least 1, but is 0",
    "1;P;-1;0;32;SIG;The number of hash columns must be at least 1, but is -1",
    "1;P;11;-1;32;SIG;The number of hash rows cannot be negative, but is -1",
    "1;P;11;0;0;SIG;The session key cannot be empty",
    "1;P;11;0;32;'';The crypto signature cannot be empty",
    "1;P;11;0;32;NULL;The crypto signature cannot be empty"})
  void write_rejectsAFieldThatReadRejects(String site, String project, int columns, long rows, int keyLength,
    String signature, String message) {
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata(site, project, columns, rows,
      new byte[keyLength], signature);
    LinkjaException error = assertThrows(LinkjaException.class, () -> tryWrite(metadata));
    assertEquals(message, error.getMessage());
  }

  @Test
  void write_writesNothingWhenAnIdIsTooLong() {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata("1".repeat(1025), "P", 11, 0,
      new byte[32], "SIG");
    assertThrows(LinkjaException.class, () -> metadata.write(new BufferedOutputStream(bytes),
      EncryptedHashFileMetadataValidationTest.resourceFile("public-test.key"),
      EncryptedHashFileMetadataValidationTest.passThroughCrypto()));
    assertEquals(0, bytes.size());
  }

  @Test
  void write_acceptsOneColumnAndZeroRows() throws Exception {
    byte[] written = tryWrite(new EncryptedHashFileMetadata("1", "P", 1, 0, new byte[32], "SIG")).toByteArray();
    EncryptedHashFileMetadata read = EncryptedHashFileMetadata.read(
      new BufferedInputStream(new ByteArrayInputStream(written)),
      EncryptedHashFileMetadataValidationTest.resourceFile("private-test.key"),
      EncryptedHashFileMetadataValidationTest.passThroughCrypto());
    assertEquals(1, read.getNumHashColumns());
    assertEquals(0, read.getNumHashRows());
  }

  @Test
  void writeUpdatedNumHashRows_rejectsAFileAfterARefusedHeader(@TempDir Path folder) throws Exception {
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata("", "P", 11, 5, new byte[32], "SIG");
    assertThrows(LinkjaException.class, () -> tryWrite(metadata));
    byte[] original = new byte[64];
    Path other = Files.write(folder.resolve("other.bin"), original);
    assertThrows(LinkjaException.class, () -> metadata.writeUpdatedNumHashRows(other.toFile()));
    assertArrayEquals(original, Files.readAllBytes(other));
  }

  @Test
  void writeUpdatedNumHashRows_rejectsANegativeCount(@TempDir Path folder) throws Exception {
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata("1", "P", 11, 0, new byte[32], "SIG");
    File file = folder.resolve("hashes.enc").toFile();
    Files.write(file.toPath(), tryWrite(metadata).toByteArray());
    byte[] original = Files.readAllBytes(file.toPath());
    metadata.setNumHashRows(-1);
    assertThrows(LinkjaException.class, () -> metadata.writeUpdatedNumHashRows(file));
    assertArrayEquals(original, Files.readAllBytes(file.toPath()));
  }
}
