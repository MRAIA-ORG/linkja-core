package org.linkja.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FileHelperTest {
  /**
   * Simulates a pipe or socket that delivers one byte at a time and reports 0 available bytes between chunks, so
   * BufferedInputStream.read can return a short count before EOF.
   */
  static class ChunkedZeroAvailableInputStream extends FilterInputStream {
    ChunkedZeroAvailableInputStream(InputStream in) {
      super(in);
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      return super.read(b, off, Math.min(len, 1));
    }

    @Override
    public int available() {
      return 0;
    }
  }

  @Test
  void readInt_readsFullValueFromChunkedStreamWithZeroAvailable() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    BufferedOutputStream bufferedOut = new BufferedOutputStream(out);
    FileHelper.writeInt(bufferedOut, 0x12345678);
    bufferedOut.flush();

    BufferedInputStream in = new BufferedInputStream(
      new ChunkedZeroAvailableInputStream(new ByteArrayInputStream(out.toByteArray())), 2);
    assertEquals(0x12345678, FileHelper.readInt(in, "int error"));
  }

  @Test
  void readLong_readsFullValueFromChunkedStreamWithZeroAvailable() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    BufferedOutputStream bufferedOut = new BufferedOutputStream(out);
    FileHelper.writeLong(bufferedOut, 0x0102030405060708L);
    bufferedOut.flush();

    BufferedInputStream in = new BufferedInputStream(
      new ChunkedZeroAvailableInputStream(new ByteArrayInputStream(out.toByteArray())), 2);
    assertEquals(0x0102030405060708L, FileHelper.readLong(in, "long error"));
  }

  @Test
  void writeIntAndReadInt_roundTripsBoundaryValues() throws Exception {
    int[] values = {0, 1, -1, Integer.MIN_VALUE, Integer.MAX_VALUE};
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    BufferedOutputStream bufferedOut = new BufferedOutputStream(out);
    for (int value : values) {
      FileHelper.writeInt(bufferedOut, value);
    }
    bufferedOut.flush();

    BufferedInputStream in = new BufferedInputStream(new ByteArrayInputStream(out.toByteArray()));
    for (int expected : values) {
      assertEquals(expected, FileHelper.readInt(in, "int error"));
    }
  }

  @Test
  void writeLongAndReadLong_roundTripsBoundaryValues() throws Exception {
    long[] values = {0L, 1L, -1L, Long.MIN_VALUE, Long.MAX_VALUE};
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    BufferedOutputStream bufferedOut = new BufferedOutputStream(out);
    for (long value : values) {
      FileHelper.writeLong(bufferedOut, value);
    }
    bufferedOut.flush();

    BufferedInputStream in = new BufferedInputStream(new ByteArrayInputStream(out.toByteArray()));
    for (long expected : values) {
      assertEquals(expected, FileHelper.readLong(in, "long error"));
    }
  }

  @Test
  void writeLong_randomAccessFileWritesReadableLong(@TempDir Path folder) throws Exception {
    Path file = folder.resolve("long.bin");
    try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "rw")) {
      FileHelper.writeLong(raf, 0x7FEDCBA987654321L);
    }

    BufferedInputStream in = new BufferedInputStream(Files.newInputStream(file));
    try (in) {
      assertEquals(0x7FEDCBA987654321L, FileHelper.readLong(in, "long error"));
    }
  }

  @Test
  void readInt_throwsLinkjaExceptionOnTruncatedStream() {
    BufferedInputStream in = new BufferedInputStream(new ByteArrayInputStream(new byte[] {1, 2, 3}));
    LinkjaException error = assertThrows(LinkjaException.class, () -> FileHelper.readInt(in, "short int"));
    assertEquals("short int", error.getMessage());
  }

  @Test
  void readLong_throwsLinkjaExceptionOnTruncatedStream() {
    BufferedInputStream in = new BufferedInputStream(new ByteArrayInputStream(new byte[] {1, 2, 3, 4, 5, 6, 7}));
    LinkjaException error = assertThrows(LinkjaException.class, () -> FileHelper.readLong(in, "short long"));
    assertEquals("short long", error.getMessage());
  }
}
