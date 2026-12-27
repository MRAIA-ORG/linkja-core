package org.linkja.core.hashfile;

import org.linkja.core.EncryptedHashFileMetadata;
import org.linkja.core.LinkjaException;
import org.linkja.core.crypto.Crypto;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads a v1 hash file, as HashFileWriter and linkja-hashing 1.1.1 write it (ADR 0001).
 *
 * The constructor reads the header and the envelope, and unlocks the session key with the RSA private key. A bad or
 * truncated header, or one without 11 hash columns, throws LinkjaException with a message that names the part that is
 * wrong. readRow gives the values of one row, in HashRule order: each secure hash with the session key, row ID and
 * token ID taken out again, in upper case, and "" for an empty value (64 zero bytes). close and a failed constructor
 * overwrite the session key with zero bytes. An empty PIDHASH is an error, because a v1 file never has a row without
 * one.
 */
public class HashFileReader implements Closeable {
  private final Crypto crypto;
  private final BufferedInputStream stream;
  private final EncryptedHashFileMetadata metadata;
  private long numRows = 0;

  public HashFileReader(Path path, File rsaPrivateKey, Crypto crypto) throws IOException, LinkjaException {
    this.crypto = crypto;
    this.stream = new BufferedInputStream(Files.newInputStream(path));
    EncryptedHashFileMetadata readMetadata = null;
    try {
      readMetadata = EncryptedHashFileMetadata.read(stream, rsaPrivateKey, crypto);
      if (readMetadata.getNumHashColumns() != HashRule.values().length) {
        throw new LinkjaException(String.format("A v1 hash file has %d hash columns, but its header says %d",
          HashRule.values().length, readMetadata.getNumHashColumns()));
      }
    } catch (Throwable e) {
      if (readMetadata != null) {
        readMetadata.clearSessionKey();
      }
      HashFileWriter.closeAfterFailure(stream, e);
      throw e;
    }
    this.metadata = readMetadata;
  }

  /** The header of the file: site ID, project ID, number of hash columns and rows, and the session key. */
  public EncryptedHashFileMetadata metadata() {
    return metadata;
  }

  /**
   * Gives the values of the next row, or null after the last row. Throws LinkjaException when a hash value block is
   * invalid, when a PIDHASH is empty, when the file ends before the number of rows its header gives, or when data
   * follows the last row. Do not call readRow again after an error.
   */
  public String[] readRow() throws IOException, LinkjaException {
    if (numRows == metadata.getNumHashRows()) {
      if (stream.read() != -1) {
        throw new LinkjaException(String.format("The hash file has more data after its %d rows", numRows));
      }
      return null;
    }
    numRows++;
    String rowId = Long.toString(numRows);
    String[] values = new String[metadata.getNumHashColumns()];
    for (int column = 0; column < values.length; column++) {
      byte[] data = stream.readNBytes(HashFileWriter.HASH_VALUE_LENGTH);
      if (data.length != HashFileWriter.HASH_VALUE_LENGTH) {
        throw new LinkjaException(String.format("The hash file ends in row %d, but its header says it has %d rows",
          numRows, metadata.getNumHashRows()));
      }
      // A valid block is either 64 zero bytes (empty hash value) or 64 ASCII hex characters.
      boolean empty = isEmptyBlock(data, numRows, column + 1);
      if (empty && column == HashRule.PIDHASH.ordinal()) {
        throw new LinkjaException(String.format("The hash file has an empty PIDHASH in row %d, column %d", numRows,
          column + 1));
      }
      values[column] = empty ? "" : crypto.revertSecureHash(
        new String(data, StandardCharsets.US_ASCII), metadata.getSessionKey(), rowId,
        Integer.toString(column + 1)).toUpperCase();
    }
    return values;
  }

  /**
   * Checks that a 64-byte hash block is either all zero bytes (empty value) or all ASCII hex characters.
   * Rejects mixed-zero or non-hex blocks with LinkjaException naming the 1-based row and column.
   */
  private static boolean isEmptyBlock(byte[] block, long rowNumber, int columnNumber) throws LinkjaException {
    int zeroBytes = 0;
    int hexBytes = 0;
    for (byte value : block) {
      if (value == 0) {
        zeroBytes++;
      } else if (isAsciiHex(value)) {
        hexBytes++;
      }
    }
    if (zeroBytes == block.length) {
      return true;
    }
    if (hexBytes == block.length) {
      return false;
    }
    throw new LinkjaException(String.format(
      "The hash file has an invalid hash value in row %d, column %d", rowNumber, columnNumber));
  }

  private static boolean isAsciiHex(byte value) {
    return (value >= '0' && value <= '9')
      || (value >= 'a' && value <= 'f')
      || (value >= 'A' && value <= 'F');
  }

  @Override
  public void close() throws IOException {
    try {
      stream.close();
    } finally {
      metadata.clearSessionKey();
    }
  }
}
