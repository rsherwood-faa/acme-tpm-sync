package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.PlatformHelper.OS;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties.CapiKeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties.PkcsKeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties.PlatformKeyStoreProperties;
import tools.jackson.core.JacksonException;
import tools.jackson.dataformat.toml.TomlMapper;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Optional;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;

public class ApplicationPropertiesTest {
    private static OS testOs;
    @BeforeAll
    void getOS() throws AcmeTpmException {
        var osStr = System.getProperty("os.name").toLowerCase();
        if (osStr.contains("win")) {
            testOs = OS.Windows;
        } else if (osStr.contains("linux")) {
            testOs = OS.Linux;
        } else {
            throw new AcmeTpmException("Not running on Windows or Linux");
        }
    }

    @Test
    void testLoadDefault() throws AcmeTpmException {
        ApplicationProperties testDefaultProperties;
        try(var defaultPropertyStream = ApplicationProperties.class.getResourceAsStream("/acmetpm.toml")) {
            TomlMapper propMapper = TomlMapper.builder().build();
            testDefaultProperties = propMapper.readValue(defaultPropertyStream, ApplicationProperties.class);
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException("Unable to build default properties from toml: " + e.getMessage());
        }
        Assertions.assertInstanceOf(ApplicationProperties.class, testDefaultProperties);

        Assertions.assertInstanceOf(Path.class, testDefaultProperties.applicationBaseDir());

        var crypto = Assertions.assertInstanceOf(ApplicationProperties.CryptoProperties.class, testDefaultProperties.crypto());
        Assertions.assertInstanceOf(String.class, crypto.keypairAlgorithm());
        Assertions.assertInstanceOf(String.class, crypto.certSigAlgorithm());
        Assertions.assertInstanceOf(Optional.class, crypto.ecParameterSpec());
        crypto.ecParameterSpec().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));
        // The default property file specifies EC, so rsaKeySize should be empty.
        Assertions.assertInstanceOf(Optional.class, crypto.rsaKeySize());
        Assertions.assertTrue(crypto.rsaKeySize().isEmpty());
        
        // TODO: Need to fix these so that we're testing both windows and linux since the properties are different.
        var keyStore = Assertions.assertInstanceOf(ApplicationProperties.KeyStoreProperties.class, testDefaultProperties.keystore());
        Assertions.assertInstanceOf(String.class, keyStore.acmeAccountKeyAlias());
        Assertions.assertInstanceOf(String.class, keyStore.trustStoreFile());
        Assertions.assertInstanceOf(String.class, keyStore.trustStorePassword());
        Assertions.assertInstanceOf(PlatformKeyStoreProperties.class, keyStore.platformKeyStore());

        var platformKeyStore = keyStore.platformKeyStore();
        if (testOs == OS.Windows) {
            Assertions.assertInstanceOf(CapiKeyStoreProperties.class, platformKeyStore);
        } else if (testOs == OS.Linux) {
            Assertions.assertInstanceOf(PkcsKeyStoreProperties.class, platformKeyStore);
            var pkcsProps = (PkcsKeyStoreProperties) platformKeyStore;
            Assertions.assertInstanceOf(String.class, pkcsProps.tokenLabel());
            Assertions.assertInstanceOf(String.class, pkcsProps.tokenPassword());
            Assertions.assertInstanceOf(String.class, pkcsProps.tokenLibraryPath());
            Assertions.assertInstanceOf(String.class, pkcsProps.jcaConfigFile());
        }  

        var acme = Assertions.assertInstanceOf(ApplicationProperties.AcmeProperties.class, testDefaultProperties.acme());
        Assertions.assertInstanceOf(Optional.class, acme.accountURL());
        acme.accountURL().ifPresent(value -> Assertions.assertInstanceOf(URL.class, value));
        Assertions.assertInstanceOf(Optional.class, acme.accountEmail());
        acme.accountEmail().ifPresent(value -> Assertions.assertInstanceOf(String.class, value));
    }

    @Test
    void testUpdateFromFile() {

    }
}
