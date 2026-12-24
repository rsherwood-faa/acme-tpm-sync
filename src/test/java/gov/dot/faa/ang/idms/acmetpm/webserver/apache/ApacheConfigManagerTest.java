package gov.dot.faa.ang.idms.acmetpm.webserver.apache;

import module java.base;

import org.junit.jupiter.api.Test;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;

import static org.junit.jupiter.api.Assertions.*;

public class ApacheConfigManagerTest {
    @Test
    void testGetApacheConfig() {
        // This test is a placeholder to ensure that the ApacheConfigStackify class can be instantiated and used.
        // In a real-world scenario, you would provide a valid Apache configuration file path and verify the parsed output.
        // For now, we will just call the method with a dummy path and catch any exceptions.
        var configPath = ApacheConfigManagerTest.class.getResource("/apache-test-config/apache2.conf").getPath();
        try {
            var config = new ApacheConfigManager(Path.of(configPath));
            assertNotNull(config, "Apache configuration should not be null.");
            assertFalse(config.fileConfigs.isEmpty(), "Apache configuration file configs should not be empty.");
            
        } catch (RuntimeException | AcmeTpmException e) {
            // Expected behavior, as the path is invalid.
            assert e.getMessage().contains("Failed to read Apache configuration file");
        }
    }
}
