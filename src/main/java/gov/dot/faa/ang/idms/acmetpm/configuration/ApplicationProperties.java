package gov.dot.faa.ang.idms.acmetpm.configuration;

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
        URI serverUri,
        Integer renewalWindowDays,
        Optional<URL> accountURL,
        Optional<String> accountEmail) {

            public AcmeProperties {
                serverUri = Objects.requireNonNull(serverUri);
                renewalWindowDays = Objects.requireNonNull(renewalWindowDays);
                accountURL = Objects.requireNonNull(accountURL);
                accountEmail = Objects.requireNonNull(accountEmail);
            }
        }


    public ApplicationProperties withNewAcmeAccountUrl(URL accountUrl) {
        Objects.requireNonNull(accountUrl, "accountUrl cannot be null");
        var newAcmeProps = new AcmeProperties(
                this.acme().serverUri(),
                this.acme.renewalWindowDays(),
                Optional.of(accountUrl),
                this.acme().accountEmail());

        return this.withUpdatedAcmeProperties(newAcmeProps);
    }

    public ApplicationProperties withNewAccountEmail(String userEmail) {
        Objects.requireNonNull(userEmail, "userEmail cannot be null");
        var newAcmeProps = new AcmeProperties(
                this.acme().serverUri(),
                this.acme().renewalWindowDays(),
                this.acme().accountURL(),
                Optional.of(userEmail));

        return this.withUpdatedAcmeProperties(newAcmeProps);
    }

    private ApplicationProperties withUpdatedAcmeProperties(AcmeProperties acme) {
        Objects.requireNonNull(acme);
        return new ApplicationProperties(
                this.applicationBaseDir(),
                this.crypto(),
                this.keystore(),
                acme);
    }
}