package gov.dot.faa.ang.idms.acmetpm.config;

import module java.base;

import org.jspecify.annotations.NullMarked;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;

@NullMarked
public record ApplicationProperties(
        Path applicationBaseDir,
        CryptoProperties crypto,
        KeyStoreProperties keystore,
        AcmeProperties acme) {

    public record CryptoProperties(
            String keypairAlgorithm,
            String certSigAlgorithm,
            Optional<String> ecParameterSpec,
            Optional<Integer> rsaKeySize) {}

    public record KeyStoreProperties(
            String acmeAccountKeyAlias,
            String trustStoreFile,
            String trustStorePassword,
            PlatformKeyStoreProperties platformKeyStore
        ) {

            public sealed interface PlatformKeyStoreProperties
                    permits CapiKeyStoreProperties, PkcsKeyStoreProperties {
            }

            public record CapiKeyStoreProperties(
                // No usefule properties yet.
            ) implements PlatformKeyStoreProperties {}

            public record PkcsKeyStoreProperties(
                    String tokenLabel,
                    String tokenPassword,
                    String tokenLibraryPath,
                    String jcaConfigFile
            ) implements PlatformKeyStoreProperties {}
    }

    public record AcmeProperties(
            URL serverUrl,
            Integer renewalWindowDays,
            Optional<URL> accountURL,
            Optional<String> accountEmail) {}


    public ApplicationProperties withNewAcmeAccountUrl(URL accountUrl) throws AcmeTpmException {
        Objects.requireNonNull(accountUrl, "accountUrl cannot be null");
        var newAcmeProps = new AcmeProperties(
                this.acme().serverUrl(),
                this.acme.renewalWindowDays(),
                Optional.of(accountUrl),
                this.acme().accountEmail());

        return this.withUpdatedAcmeProperties(newAcmeProps);
    }

    public ApplicationProperties withNewAccountEmail(String userEmail) throws AcmeTpmException {
        Objects.requireNonNull(userEmail, "userEmail cannot be null");
        var newAcmeProps = new AcmeProperties(
                this.acme().serverUrl(),
                this.acme().renewalWindowDays(),
                this.acme().accountURL(),
                Optional.of(userEmail));

        return this.withUpdatedAcmeProperties(newAcmeProps);
    }

    private ApplicationProperties withUpdatedAcmeProperties(AcmeProperties acme) {
        return new ApplicationProperties(
                this.applicationBaseDir(),
                this.crypto(),
                this.keystore(),
                acme);
    }
}