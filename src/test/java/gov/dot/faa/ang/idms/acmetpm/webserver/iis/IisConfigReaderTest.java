package gov.dot.faa.ang.idms.acmetpm.webserver.iis;

import module java.base;

import org.junit.jupiter.api.Test;

import gov.dot.faa.ang.idms.acmetpm.webserver.IisWebServerBridge;

import static org.junit.jupiter.api.Assertions.*;

public class IisConfigReaderTest {
    @Test
    void testApplyConfig() {

    }

    @Test
    void testReadConfig() {
        assertDoesNotThrow(() -> {
            IisConfigReader reader = new IisConfigReader();
            var siteConfigs = reader.readConfig();
            assertNotNull(siteConfigs, "Site configurations should not be null.");
            assertFalse(siteConfigs.isEmpty(), "Site configurations should not be empty.");
        }, "Reading IIS configuration should not throw an exception.");
    }

    @Test
    void testParseConfig() throws Exception {
        try (var jsonStream = IisConfigReaderTest.class.getResourceAsStream("/iis-config.json")) {
            assertNotNull(jsonStream, "Test JSON fixture should be available.");

            var json = new String(jsonStream.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            var siteConfigs = new IisWebServerBridge().getConfigRecords();

            var bindings = siteConfigs.stream().flatMap(siteconfig -> siteconfig.bindings().stream()).distinct().collect(Collectors.toList());

            assertEquals(2, siteConfigs.size());

            // Check the names of the sites
            assertEquals(
                List.of("Default Web Site", "TestSIte"), 
                siteConfigs.stream().map(x -> x.siteName()).toList());

            // only "http" and "https" should be present
            assertTrue(
                List.of("http", "https")
                .containsAll(
                    siteConfigs.stream()
                    .flatMap(siteconfig -> siteconfig.bindings().stream())
                    .map(binding -> binding.protocol())
                    .collect(Collectors.toList()))
                );

            
            assertEquals("/", siteConfigs.getFirst().bindings().getFirst().applications().getFirst().path());
            assertEquals(
                "C:\\inetpub\\wwwroot-default",
                siteConfigs.getFirst().bindings().getFirst().applications().getFirst().virtualDirectories().getFirst().physicalPath()
            );
        }
    }
}
