package org.linkja.core.hashfile;

import org.linkja.core.EncryptedHashFileMetadata;
import org.linkja.core.LinkjaException;
import org.linkja.core.crypto.Crypto;

import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

/**
 * Writes a v1 hash file, byte for byte the same as linkja-hashing 1.1.1 (ADR 0001).
 *
 * The constructor makes a new file (it fails without changing an existing file), a random session key, and writes the
 * header with a row count of 0 and the envelope. If the constructor fails after creating the new file, it closes and
 * deletes that partial file. writeRow writes the secure hash of each of the 11 plain hash values of one row. An empty
 * or null PIDHASH stops writeRow with an error, because a v1 file never has a row without one. Any other empty or null
 * value is written as 64 zero bytes, the same as linkja-hashing 1.1.1. close writes the final row count into the
 * header. A caller whose run fails after construction removes the file itself. close and a failed constructor overwrite
 * the session key arrays with zero bytes.
 */
public class HashFileWriter implements Closeable {
  public static final int SESSION_KEY_LENGTH = 32;
  // The C library gives a SHA-256 secure hash as 64 hex characters. An empty hash value is 64 zero bytes.
  static final int HASH_VALUE_LENGTH = 64;

  private final Path path;
  private final Crypto crypto;
  private final byte[] sessionKey;
  private final EncryptedHashFileMetadata metadata;
  private final BufferedOutputStream stream;
  private long numRows = 0;

  public HashFileWriter(Path path, String siteId, String projectId, File aggregatorPublicKey, Crypto crypto)
    throws IOException, LinkjaException {
    this.path = path;
    this.crypto = crypto;
    byte[] generatedKey = crypto.generateKey(SESSION_KEY_LENGTH);
    EncryptedHashFileMetadata createdMetadata = null;
    BufferedOutputStream openedStream = null;
    try {
      createdMetadata = new EncryptedHashFileMetadata(siteId, projectId, HashRule.values().length, 0, generatedKey,
        crypto.getLibrarySignature());
      openedStream = new BufferedOutputStream(Files.newOutputStream(path, StandardOpenOption.CREATE_NEW,
        StandardOpenOption.WRITE));
      createdMetadata.write(openedStream, aggregatorPublicKey, crypto);
    } catch (Throwable e) {
      clearKeys(generatedKey, createdMetadata);
      // A stream means this constructor created the file. A file that was there before stays unchanged.
      if (openedStream != null) {
        closeAfterFailure(openedStream, e);
        deleteAfterFailure(path, e);
      }
      throw e;
    }
    this.sessionKey = generatedKey;
    this.metadata = createdMetadata;
    this.stream = openedStream;
  }

  private static void clearKeys(byte[] sessionKey, EncryptedHashFileMetadata metadata) {
    if (sessionKey != null) {
      Arrays.fill(sessionKey, (byte) 0);
    }
    if (metadata != null) {
      metadata.clearSessionKey();
    }
  }

  /**
   * Writes one row. plainHashValues holds one plain hash value per hash rule, in HashRule order. A null or empty
   * PIDHASH throws IllegalArgumentException, and nothing is written for that row. Any other null or empty value is
   * written as 64 zero bytes.
   */
  public void writeRow(String[] plainHashValues) throws IOException {
    if (plainHashValues.length != HashRule.values().length) {
      throw new IllegalArgumentException(String.format("A row needs %d hash values, but has %d",
        HashRule.values().length, plainHashValues.length));
    }
    String pidhash = plainHashValues[HashRule.PIDHASH.ordinal()];
    if (pidhash == null || pidhash.isEmpty()) {
      throw new IllegalArgumentException("A row needs a PIDHASH value, but it is empty");
    }
    numRows++;
    String rowId = Long.toString(numRows);
    for (HashRule rule : HashRule.values()) {
      String value = plainHashValues[rule.ordinal()];
      if (value == null || value.isEmpty()) {
        stream.write(new byte[HASH_VALUE_LENGTH]);
      } else {
        String secureHash = crypto.createSecureHash(value, sessionKey, rowId, rule.tokenId()).toUpperCase();
        stream.write(secureHash.getBytes(StandardCharsets.US_ASCII));
      }
    }
  }

  /** Closes stream after a constructor fails. An error from close is added to failure as a suppressed error. */
  static void closeAfterFailure(Closeable stream, Throwable failure) {
    try {
      stream.close();
    } catch (Throwable closeError) {
      failure.addSuppressed(closeError);
    }
  }

  /** Deletes a newly created file after the constructor fails. Any delete error is added to failure as suppressed. */
  private static void deleteAfterFailure(Path path, Throwable failure) {
    try {
      Files.deleteIfExists(path);
    } catch (Throwable deleteError) {
      failure.addSuppressed(deleteError);
    }
  }

  /** Closes the file and writes the final row count into its header. */
  @Override
  public void close() throws IOException {
    try {
      stream.close();
      metadata.setNumHashRows(numRows);
      metadata.writeUpdatedNumHashRows(path.toFile());
    } catch (LinkjaException e) {
      throw new IOException(e);
    } finally {
      clearKeys(sessionKey, metadata);
    }
  }
}
