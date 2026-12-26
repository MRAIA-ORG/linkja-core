package org.linkja.core;

import org.linkja.core.crypto.AesEncryptParameters;
import org.linkja.core.crypto.Crypto;
import org.linkja.core.crypto.NativeCrypto;
import org.linkja.crypto.RsaResult;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.regex.Pattern;

public class EncryptedHashFileMetadata {
  private static final int METADATA_VERSION = 1;
  private static final byte[] METADATA_START_BLOCK = "-----BEGIN LINKJA HEADER-----".getBytes();
  private static final byte[] METADATA_END_BLOCK = "-----END LINKJA HEADER-----".getBytes();
  private static final byte[] ENVELOPE_START_BLOCK = "-----BEGIN LINKJA ENVELOPE-----".getBytes();
  private static final byte[] ENVELOPE_END_BLOCK = "-----END LINKJA ENVELOPE-----".getBytes();
  private static final byte BLOCK_DELIMITER = (byte)'\n';
  private static final int BLOCK_DELIMITER_LEN = 1;

  private static final int MAX_ENCRYPTION_ALGORITHM_LENGTH = 15;

  private static final int INT_BLOCK_LEN = 4;
  private static final String PEM_BOUNDARY = "-----";
  private static final String PKCS8_ENCRYPTED_KEY_HEADER =
    PEM_BOUNDARY + "BEGIN ENCRYPTED PRIVATE KEY" + PEM_BOUNDARY;
  private static final Pattern TRADITIONAL_ENCRYPTED_KEY_HEADER =
    Pattern.compile("Proc-Type:[ \\t]*4,[ \\t]*ENCRYPTED");
  private static final Pattern LINE_BREAK = Pattern.compile("\\R");

  public static final int INPUT_BUFFER_LENGTH = 1024;

  private int metadataVersion = METADATA_VERSION;
  private byte[] sessionKey;
  private String siteId;
  private String projectId;
  private int numHashColumns;
  private long numHashRows;
  private String cryptoSignature;

  private long numHashRowsPosition = -1;

  public EncryptedHashFileMetadata() {
  }

  public EncryptedHashFileMetadata(String siteId, String projectId, int numHashColumns, long numHashRows, byte[] sessionKey, String cryptoSignature) {
    this.sessionKey = sessionKey;
    this.siteId = siteId;
    this.projectId = projectId;
    this.numHashColumns = numHashColumns;
    this.numHashRows = numHashRows;
    this.sessionKey = sessionKey.clone();
    this.cryptoSignature = cryptoSignature;
  }

  public void write(BufferedOutputStream stream, File rsaPublicKey) throws IOException, LinkjaException {
    write(stream, rsaPublicKey, new NativeCrypto());
  }

  /**
   * Writes the header and envelope. The envelope is locked with crypto.rsaEncrypt. Throws LinkjaException if
   * encryption returns null.
   */
  public void write(BufferedOutputStream stream, File rsaPublicKey, Crypto crypto) throws IOException, LinkjaException {
    stream.write(METADATA_START_BLOCK);
    stream.write(BLOCK_DELIMITER);

    // Version metadata block
    FileHelper.writeInt(stream, metadataVersion);
    stream.write(BLOCK_DELIMITER);

    numHashRowsPosition = METADATA_START_BLOCK.length + (BLOCK_DELIMITER_LEN * 2) + INT_BLOCK_LEN;

    // Project and site metadata block
    if (siteId.length() > INPUT_BUFFER_LENGTH) {
      throw new LinkjaException(String.format("The site ID cannot exceed %d bytes, but is %d",
        INPUT_BUFFER_LENGTH, siteId.length()));
    }
    else if (projectId.length() > INPUT_BUFFER_LENGTH) {
      throw new LinkjaException(String.format("The project ID cannot exceed %d bytes, but is %d",
        INPUT_BUFFER_LENGTH, projectId.length()));
    }
    FileHelper.writeInt(stream, siteId.length());
    stream.write(siteId.getBytes());
    FileHelper.writeInt(stream, projectId.length());
    stream.write(projectId.getBytes());
    FileHelper.writeInt(stream, numHashColumns);

    numHashRowsPosition += siteId.length() + projectId.length() + (INT_BLOCK_LEN * 3);

    FileHelper.writeLong(stream, numHashRows);
    stream.write(BLOCK_DELIMITER);

    // Crypto metadata block
    FileHelper.writeInt(stream, sessionKey.length);
    FileHelper.writeInt(stream, cryptoSignature.length());
    stream.write(BLOCK_DELIMITER);

    stream.write(METADATA_END_BLOCK);
    stream.write(BLOCK_DELIMITER);

    // Now write out the session key and crypto information
    stream.write(ENVELOPE_START_BLOCK);
    stream.write(BLOCK_DELIMITER);

    byte[] keyBytes = Files.readAllBytes(rsaPublicKey.toPath());
    writeEncryptedBlock(stream, sessionKey, keyBytes, crypto);
    writeEncryptedBlock(stream, cryptoSignature.getBytes(), keyBytes, crypto);
    stream.write(ENVELOPE_END_BLOCK);
    stream.write(BLOCK_DELIMITER);
  }

  private static void writeEncryptedBlock(BufferedOutputStream stream, byte[] data, byte[] rsaPublicKey,
    Crypto crypto) throws IOException, LinkjaException {
    RsaResult result = crypto.rsaEncrypt(data, rsaPublicKey);
    if (result == null) {
      throw new LinkjaException(
        "Cannot encrypt the hash file envelope. The public key must be a 2048-bit RSA key in PEM format.");
    }
    FileHelper.writeInt(stream, result.data.length);
    stream.write(result.data);
  }

  /**
   * Specialized function to allow updating the value of the number of hash rows within the metadata header.  This
   * is needed because the number of rows may not be known until processing is complete and the header has already
   * been written.  Because it's a fixed field, we can overwrite the value when we know it.
   * @param file
   * @throws LinkjaException
   * @throws IOException
   */
  public void writeUpdatedNumHashRows(File file) throws LinkjaException, IOException {
    if (numHashRowsPosition <= 0) {
      throw new LinkjaException("Unable to update the number of hash rows in the output file until you have created the output file using write");
    }

    try(RandomAccessFile raf = new RandomAccessFile(file, "rw")) {
      raf.seek(numHashRowsPosition);
      FileHelper.writeLong(raf, this.numHashRows);
    }
  }

  public static EncryptedHashFileMetadata read(BufferedInputStream stream, File rsaPrivateKey) throws IOException, LinkjaException {
    return read(stream, rsaPrivateKey, new NativeCrypto());
  }

  /**
   * Reads the header and envelope. The envelope is unlocked with crypto.rsaDecrypt. Throws LinkjaException if
   * decryption returns null. The private key bytes are zeroed, and so is the session key if the read fails. On
   * success, the caller calls clearSessionKey when it no longer needs the session key.
   */
  public static EncryptedHashFileMetadata read(BufferedInputStream stream, File rsaPrivateKey, Crypto crypto)
    throws IOException, LinkjaException {
    EncryptedHashFileMetadata metadata = new EncryptedHashFileMetadata();
    readBlockNameFromStream(stream, "metadata start", METADATA_START_BLOCK);

    // Version metadata block
    int metadataVersion = FileHelper.readInt(stream, "Missing or invalid metadata version in header");
    // For now we only have one version, so it has to match exactly.  In the future this will need to be expanded to
    // handle version compatibility.
    if (metadataVersion != METADATA_VERSION) {
      throw new LinkjaException(String.format("Unknown version (%d) of metadata header format", metadataVersion));
    }
    metadata.setMetadataVersion(metadataVersion);
    readBlockDelimiter(stream, "metadata version");

    // Project and site metadata block
    String siteId = readStringFromStream(stream, "site ID");
    metadata.setSiteId(siteId);

    String projectId = readStringFromStream(stream, "project ID");
    metadata.setProjectId(projectId);

    int numHashColumns = FileHelper.readInt(stream, "Invalid number of hash values in header");
    if (numHashColumns <= 0) {
      throw new LinkjaException(String.format("Invalid number of hash values in header - there must be at least one, but found %d", numHashColumns));
    }
    metadata.setNumHashColumns(numHashColumns);

    long numHashRows = FileHelper.readLong(stream, "Invalid number of hash rows in header");
    if (numHashRows < 0) {
      throw new LinkjaException(String.format("Invalid number of hash rows in header - found %d", numHashRows));
    }
    metadata.setNumHashRows(numHashRows);

    readBlockDelimiter(stream, "project and site metadata");

    // Encryption metadata block
    int sessionKeySize = FileHelper.readInt(stream, "Invalid session key size in header");
    if (sessionKeySize <= 0) {
      throw new LinkjaException("Invalid session key length (too short) in header");
    }

    int cryptoSignatureSize = FileHelper.readInt(stream, "Invalid crypto signature size in header");
    if (cryptoSignatureSize <= 0) {
      throw new LinkjaException("Invalid crypto signature size (too short) in header");
    }

    readBlockDelimiter(stream, "encryption metadata");

    readBlockNameFromStream(stream, "metadata end", METADATA_END_BLOCK);

    readBlockNameFromStream(stream, "envelope start", ENVELOPE_START_BLOCK);

    byte[] rsaPrivateKeyBytes = Files.readAllBytes(rsaPrivateKey.toPath());
    byte[] sessionKey = null;
    String cryptoSignature;
    try {
      sessionKey = readAndDecryptFromStream(stream, rsaPrivateKeyBytes, "session key", sessionKeySize, crypto);
      cryptoSignature = new String(readAndDecryptFromStream(stream, rsaPrivateKeyBytes, "crypto signature",
        cryptoSignatureSize, crypto));
    } catch (Throwable e) {
      if (sessionKey != null) {
        Arrays.fill(sessionKey, (byte) 0);
      }
      throw e;
    } finally {
      Arrays.fill(rsaPrivateKeyBytes, (byte) 0);
    }

    metadata.setSessionKey(sessionKey);
    metadata.setCryptoSignature(cryptoSignature);

    try {
      readBlockNameFromStream(stream, "envelope end", ENVELOPE_END_BLOCK);
    } catch (Throwable e) {
      metadata.clearSessionKey();
      throw e;
    }

    return metadata;
  }

  private static void readBlockNameFromStream(BufferedInputStream stream, String blockName, byte[] blockValue) throws IOException, LinkjaException {
    byte[] buffer = new byte[blockValue.length];
    int result = stream.readNBytes(buffer, 0, blockValue.length);
    if (result != blockValue.length || !Arrays.equals(buffer, blockValue)) {
      throw new LinkjaException(String.format("Invalid %s block in header", blockName));
    }

    readBlockDelimiter(stream, String.format("%s block in header", blockName));
  }

  private static byte[] readAndDecryptFromStream(BufferedInputStream stream, byte[] rsaPrivateKey,
    String dataElementName, int expectedLength, Crypto crypto) throws LinkjaException, IOException {
    byte[] data = readByteArrayFromStream(stream, dataElementName);
    RsaResult decryptResult = crypto.rsaDecrypt(data, rsaPrivateKey);
    if (decryptResult == null) {
      if (isPassphraseProtectedKey(rsaPrivateKey)) {
        throw new LinkjaException(String.format(
          "Cannot decrypt the %s in the hash file envelope. "
            + "This private key is passphrase-protected. "
            + "The passphrase is asked two times: once for the session key and once for the crypto signature. "
            + "The passphrase can be wrong or not entered. "
            + "The private key must also be the 2048-bit RSA key in PEM format that matches this file, or the file can be damaged.",
          dataElementName));
      }
      throw new LinkjaException(String.format(
        "Cannot decrypt the %s in the hash file envelope. "
          + "The private key must be the 2048-bit RSA key in PEM format that matches this file, or the file can be damaged.",
        dataElementName));
    }
    if (decryptResult.length != expectedLength) {
      if (decryptResult.data != null) {
        Arrays.fill(decryptResult.data, (byte) 0);
      }
      throw new LinkjaException(String.format("The %s was corrupted and could not be read from the header", dataElementName));
    }

    return decryptResult.data;
  }

  private static boolean isPassphraseProtectedKey(byte[] rsaPrivateKey) {
    int offset = hasUtf8Bom(rsaPrivateKey) ? 3 : 0;
    String pem = new String(rsaPrivateKey, offset, rsaPrivateKey.length - offset, StandardCharsets.US_ASCII);
    for (String line : LINE_BREAK.split(pem)) {
      String trimmed = line.stripTrailing();
      if (PKCS8_ENCRYPTED_KEY_HEADER.equals(trimmed) || TRADITIONAL_ENCRYPTED_KEY_HEADER.matcher(trimmed).matches()) {
        return true;
      }
    }
    return false;
  }

  private static boolean hasUtf8Bom(byte[] bytes) {
    return bytes.length >= 3
      && bytes[0] == (byte) 0xEF
      && bytes[1] == (byte) 0xBB
      && bytes[2] == (byte) 0xBF;
  }

  private static String readStringFromStream(BufferedInputStream stream, String dataElementName) throws LinkjaException, IOException {
    byte[] data = readByteArrayFromStream(stream, dataElementName);
    String string = new String(data, 0, data.length);
    return string;
  }

  private static byte[] readByteArrayFromStream(BufferedInputStream stream, String dataElementName) throws LinkjaException, IOException {
    int dataSize = FileHelper.readInt(stream, String.format("Invalid %s length in header", dataElementName));
    if (dataSize <= 0) {
      throw new LinkjaException(String.format("Invalid %s length (too short) in header", dataElementName));
    } else if (dataSize > INPUT_BUFFER_LENGTH) {
      throw new LinkjaException(String.format("Invalid %s length (too long) in header", dataElementName));
    }
    byte[] buffer = new byte[dataSize];
    int result = stream.readNBytes(buffer, 0, dataSize);
    if (result != dataSize) {
      throw new LinkjaException(String.format("Invalid %s in header", dataElementName));
    }

    return buffer;
  }

  private static void readBlockDelimiter(BufferedInputStream stream, String position) throws IOException, LinkjaException {
    byte[] buffer = new byte[BLOCK_DELIMITER_LEN];
    int result = stream.readNBytes(buffer, 0, BLOCK_DELIMITER_LEN);
    if (result != BLOCK_DELIMITER_LEN || buffer[0] != BLOCK_DELIMITER) {
      throw new LinkjaException(String.format("Missing or invalid delimiter after %s", position));
    }
  }

  public int getMetadataVersion() {
    return metadataVersion;
  }

  public void setMetadataVersion(int metadataVersion) {
    this.metadataVersion = metadataVersion;
  }

  public String getSiteId() {
    return siteId;
  }

  public void setSiteId(String siteId) {
    this.siteId = siteId;
  }

  public String getProjectId() {
    return projectId;
  }

  public void setProjectId(String projectId) {
    this.projectId = projectId;
  }

  public int getNumHashColumns() {
    return numHashColumns;
  }

  public void setNumHashColumns(int numHashColumns) {
    this.numHashColumns = numHashColumns;
  }

  public long getNumHashRows() {
    return numHashRows;
  }

  public void setNumHashRows(long numHashRows) {
    this.numHashRows = numHashRows;
  }

  public byte[] getSessionKey() {
    return sessionKey;
  }

  public void setSessionKey(byte[] sessionKey) {
    this.sessionKey = sessionKey;
  }

  /** Overwrites the session key array with zero bytes and drops it. Safe to call more than once. */
  public void clearSessionKey() {
    if (sessionKey != null) {
      Arrays.fill(sessionKey, (byte) 0);
      sessionKey = null;
    }
  }

  public String getCryptoSignature() {
    return cryptoSignature;
  }

  public void setCryptoSignature(String cryptoSignature) {
    this.cryptoSignature = cryptoSignature;
  }
}
