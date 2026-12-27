package org.linkja.core;

/** The checks that EncryptedHashFileMetadata.write makes before it writes the first byte, as read makes them. */
final class HashFileHeaderCheck {
  private HashFileHeaderCheck() {
  }

  static void checkWritable(EncryptedHashFileMetadata metadata) throws LinkjaException {
    checkId("site ID", metadata.getSiteId());
    checkId("project ID", metadata.getProjectId());
    if (metadata.getNumHashColumns() < 1) {
      throw new LinkjaException(String.format("The number of hash columns must be at least 1, but is %d",
        metadata.getNumHashColumns()));
    }
    checkNumHashRows(metadata.getNumHashRows());
    if (metadata.getSessionKey() == null || metadata.getSessionKey().length == 0) {
      throw new LinkjaException("The session key cannot be empty");
    }
    if (metadata.getCryptoSignature() == null || metadata.getCryptoSignature().isEmpty()) {
      throw new LinkjaException("The crypto signature cannot be empty");
    }
  }

  static void checkNumHashRows(long numHashRows) throws LinkjaException {
    if (numHashRows < 0) {
      throw new LinkjaException(String.format("The number of hash rows cannot be negative, but is %d", numHashRows));
    }
  }

  private static void checkId(String name, String id) throws LinkjaException {
    if (id == null || id.isEmpty()) {
      throw new LinkjaException(String.format("The %s cannot be empty", name));
    }
    if (id.length() > EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH) {
      throw new LinkjaException(String.format("The %s cannot exceed %d bytes, but is %d", name,
        EncryptedHashFileMetadata.INPUT_BUFFER_LENGTH, id.length()));
    }
  }
}
