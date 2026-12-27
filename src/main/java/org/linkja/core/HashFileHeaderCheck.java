package org.linkja.core;

/**
 * The limits that the fields of a hash file header must meet before EncryptedHashFileMetadata writes them. They are the
 * limits that EncryptedHashFileMetadata.read applies to these fields. The length of an ID is its number of characters,
 * so an ID that is not ASCII still gives a header that read refuses (ADR 0001 leaves that to format v2). The messages
 * do not give the value of an ID.
 */
final class HashFileHeaderCheck {
  private HashFileHeaderCheck() {
  }

  /** Throws LinkjaException for the first header field that read does not accept. */
  static void checkWritable(EncryptedHashFileMetadata metadata) throws LinkjaException {
    if (metadata.getMetadataVersion() != EncryptedHashFileMetadata.METADATA_VERSION) {
      throw new LinkjaException(String.format("The metadata version must be %d, but is %d",
        EncryptedHashFileMetadata.METADATA_VERSION, metadata.getMetadataVersion()));
    }
    checkId("site ID", metadata.getSiteId());
    checkId("project ID", metadata.getProjectId());
    if (metadata.getNumHashColumns() <= 0) {
      throw new LinkjaException(String.format("The number of hash columns must be at least 1, but is %d",
        metadata.getNumHashColumns()));
    }
    checkNumHashRows(metadata.getNumHashRows());
    if (metadata.getSessionKey() == null || metadata.getSessionKey().length == 0) {
      throw new LinkjaException("The session key cannot be empty");
    }
    checkNotEmpty("crypto signature", metadata.getCryptoSignature());
  }

  /** Zero is valid: a writer writes 0 first and puts the final count in when it closes the file. */
  static void checkNumHashRows(long numHashRows) throws LinkjaException {
    if (numHashRows < 0) {
      throw new LinkjaException(String.format("The number of hash rows cannot be negative, but is %d", numHashRows));
    }
  }

  private static void checkId(String fieldName, String value) throws LinkjaException {
    checkNotEmpty(fieldName, value);
    if (value.length() > EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH) {
      throw new LinkjaException(String.format("The %s cannot exceed %d bytes, but is %d", fieldName,
        EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH, value.length()));
    }
  }

  private static void checkNotEmpty(String fieldName, String value) throws LinkjaException {
    if (value == null || value.isEmpty()) {
      throw new LinkjaException(String.format("The %s cannot be empty", fieldName));
    }
  }
}
