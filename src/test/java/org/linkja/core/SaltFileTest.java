package org.linkja.core;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class SaltFileTest {

  @Test
  void setMinSaltLength_Invalid() {
    SaltFile file = new SaltFile();
    assertThrows(LinkjaException.class, () -> file.setMinSaltLength(-1));
  }

  @Test
  void setMinSaltLength_Valid() throws LinkjaException {
    SaltFile file = new SaltFile();
    assertEquals(SaltFile.ABS_MIN_SALT_LENGTH, file.getMinSaltLength());
    file.setMinSaltLength(100);
    assertEquals(100, file.getMinSaltLength());
  }

  @Test
  void load_null() {
    SaltFile file = new SaltFile();
    assertThrows(LinkjaException.class, () -> file.load(null));
  }

  @Test
  void load_invalid() throws Exception {
    ClassLoader classLoader = getClass().getClassLoader();
    File saltFile = new File(classLoader.getResource("invalid_salt.txt").toURI());
    SaltFile file = new SaltFile();
    assertThrows(LinkjaException.class, () -> file.load(saltFile));
  }

  @Test
  void load_valid() throws Exception {
    ClassLoader classLoader = getClass().getClassLoader();
    File saltFile = new File(classLoader.getResource("unencrypted_salt.txt").toURI());
    String[] saltFileContents = Files.readAllLines(saltFile.toPath()).get(0).split(",");

    SaltFile file = new SaltFile();
    file.load(saltFile);
    assertEquals(saltFileContents[0], file.getSiteID());
    assertEquals(saltFileContents[1], file.getSiteName());
    assertEquals(saltFileContents[2], file.getPrivateSalt());
    assertEquals(saltFileContents[3], file.getProjectSalt());
    assertEquals(saltFileContents[4], file.getProjectName());
  }

  @Test
  void save_null() {
    SaltFile file = new SaltFile();
    assertThrows(LinkjaException.class, () -> file.save(null));
  }

  @Test
  void save_valid() throws Exception {
    ClassLoader classLoader = getClass().getClassLoader();

    // Load the gold standard
    File saltFile = new File(classLoader.getResource("unencrypted_salt.txt").toURI());
    String validSaltFileContents = Files.readAllLines(saltFile.toPath()).get(0);

    // Create a SaltFile object from that content
    SaltFile file = new SaltFile();
    file.load(saltFile);

    // Call the save method.  Yes it's the same content, but that's the test.  We just want
    // it to write to another file.
    File tempFile = File.createTempFile("salt-", ".txt");
    tempFile.deleteOnExit();
    file.save(tempFile);

    // Reload to see what we wrote
    String saltFileContents = Files.readAllLines(tempFile.toPath()).get(0);

    // Make sure it's the same
    assertEquals(validSaltFileContents, saltFileContents);
  }

  @Test
  void load_rejectsExtraField(@TempDir Path dir) throws Exception {
    assertLoadRejected(dir, "1,Site,1234567890123,5756355ac9c50,73414bc3098c7,Linkja Project");
  }

  @Test
  void load_rejectsTrailingComma(@TempDir Path dir) throws Exception {
    assertLoadRejected(dir, "1,Site,5756355ac9c50,73414bc3098c7,Linkja Project,");
  }

  @Test
  void loadFromParts_rejectsWrongPartCount() {
    SaltFile file = new SaltFile();
    assertThrows(LinkjaException.class, () -> file.loadFromParts(
            new String[] {"1", "Site", "5756355ac9c50", "73414bc3098c7"}));
    assertThrows(LinkjaException.class, () -> file.loadFromParts(
            new String[] {"1", "Site", "5756355ac9c50", "73414bc3098c7", "Proj", "extra"}));
  }

  @Test
  void save_nullSite_writesNoFile(@TempDir Path dir) {
    SaltFile file = new SaltFile();
    file.setSite(null);
    Path target = dir.resolve("salt.txt");
    LinkjaException exception = assertThrows(LinkjaException.class, () -> file.save(target.toFile()));
    assertEquals("Site cannot be null", exception.getMessage());
    assertFalse(Files.exists(target));
  }

  @TestFactory
  Stream<DynamicTest> save_rejectsSeparators_writesNoFile(@TempDir Path dir) {
    List<String> fields = List.of("site ID", "site name", "private salt", "project salt", "project name");
    return fields.stream().flatMap(field -> Stream.of(",", "\r", "\n").map(separator ->
            DynamicTest.dynamicTest(String.format("%s with U+%04X", field, (int) separator.charAt(0)), () -> {
              // The separator sits mid-value, because Site trims leading and trailing line breaks
              String bad = "secretvalue" + separator + "1234567890";
              SaltFile file = new SaltFile();
              file.loadFromParts(new String[] {"1", "Site", "5756355ac9c50", "73414bc3098c7", "Proj"});
              Site site = new Site();
              site.setSiteID(field.equals("site ID") ? bad : "1");
              site.setSiteName(field.equals("site name") ? bad : "Site");
              file.setSite(site);
              if (field.equals("private salt")) file.setPrivateSalt(bad);
              if (field.equals("project salt")) file.setProjectSalt(bad);
              if (field.equals("project name")) file.setProjectName(bad);

              Path target = dir.resolve("salt.txt");
              LinkjaException exception = assertThrows(LinkjaException.class, () -> file.save(target.toFile()));
              // An exact match also proves that the message does not carry the value
              assertEquals(String.format("The %s cannot contain a comma or line break", field), exception.getMessage());
              assertFalse(Files.exists(target));
            })));
  }

  private static void assertLoadRejected(Path dir, String line) throws Exception {
    Path saltFile = Files.writeString(dir.resolve("salt.txt"), line);
    SaltFile file = new SaltFile();
    assertThrows(LinkjaException.class, () -> file.load(saltFile.toFile()));
  }

  @Test
  void getSaltFileName_NullEmpty() {
    SaltFile file = new SaltFile();
    LinkjaException exception = assertThrows(LinkjaException.class, () -> file.getSaltFileName(null, "ok"));
    assertTrue(exception.getMessage().equals("The project name cannot be empty"));
    exception = assertThrows(LinkjaException.class, () -> file.getSaltFileName("", "ok"));
    assertTrue(exception.getMessage().equals("The project name cannot be empty"));
    exception = assertThrows(LinkjaException.class, () -> file.getSaltFileName("ok", null));
    assertTrue(exception.getMessage().equals("The site ID cannot be empty"));
    exception = assertThrows(LinkjaException.class, () -> file.getSaltFileName("ok", ""));
    assertTrue(exception.getMessage().equals("The site ID cannot be empty"));
  }

  @Test
  void getSaltFileName_ValidParameters() throws LinkjaException {
    SaltFile file = new SaltFile();
    assertTrue(file.getSaltFileName("1", "2").startsWith("1_2_"));
    assertTrue(file.getSaltFileName("project1", "001").startsWith("project1_001_"));
  }

  @Test
  void getSaltFileName_ReplaceCharacters() throws LinkjaException {
    SaltFile file = new SaltFile();
    assertTrue(file.getSaltFileName(" _ & 0zee ", "1 !!!").startsWith("_0zee_1_"));
    //TODO - ideally we should make sure after stripping invalid characters we're left with something. Maybe in the future?
    assertTrue(file.getSaltFileName("*@()(#)$ ", " !!!").startsWith("__"));
  }
}
