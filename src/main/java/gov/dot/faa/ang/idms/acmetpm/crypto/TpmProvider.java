package gov.dot.faa.ang.idms.acmetpm.crypto;

import module java.base;

// Manually import because java.base has X509Certificate classes in multiple locations *eye roll*
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;

import org.slf4j.*;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.CryptoProperties;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.crypto.keystore.*;

public class TpmProvider {
    private static final Logger logger = LoggerFactory.getLogger(TpmProvider.class);
    private static KeyStoreProperties keyStoreProps;
    private static TpmKeyStore tpmKeyStore;
    private static String accountKeyPairAlias = "accountKey";

    public record KeyInformation(
            String publicCertificateInformation,
            Optional<String> privateKeyInformation // Needed for apache, but not for IIS
    // Update. apache may be able to take key and cert together
    // see https://httpd.apache.org/docs/current/mod/mod_ssl.html#sslcertificatefile
    ) {
    }

    /**
     * Initializes the TPM-backed keystore for the selected operating system.
     *
     * @param keystoreProps keystore settings for the platform
     * @param os            operating system whose keystore implementation should be
     *                      used
     * @throws AcmeTpmException if the operating system and keystore settings do not
     *                          match
     *                          or the keystore cannot be initialized
     */
    public TpmProvider(KeyStoreProperties keystoreProps, PlatformHelper.OS os) throws AcmeTpmException {
        TpmProvider.keyStoreProps = keystoreProps;
        if (os == PlatformHelper.OS.Windows 
            && keystoreProps.platformKeyStore() instanceof KeyStoreProperties.CapiKeyStoreProperties capiKeyStoreProps) {
            // On windows, we ignore the password and the jcaConfigFile, since the CAPI
            // keystore is used and the user must be logged in to access it.
            TpmProvider.tpmKeyStore = new CapiTpmKeyStore(capiKeyStoreProps);
        } else if (os == PlatformHelper.OS.Linux 
            && keystoreProps.platformKeyStore() instanceof KeyStoreProperties.PkcsKeyStoreProperties pkcsKeyStoreProps) {
            TpmProvider.tpmKeyStore = new PkcsTpmKeyStore(pkcsKeyStoreProps);
        } else {
            throw new AcmeTpmException("Mismatch between OS and keystore configuration.");
        }
    }

    /**
     * Returns the aliases for managed domain keys, excluding the account key.
     *
     * @return aliases of the managed domain keys
     * @throws AcmeTpmException if the keystore aliases cannot be read
     */
    public ArrayList<String> getDomainAliases() throws AcmeTpmException {
        var aliases = new ArrayList<String>();
        try {
            tpmKeyStore.getJavaKeyStore().aliases().asIterator().forEachRemaining(aliases::add);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException(e.getMessage());
        }
        aliases.remove(accountKeyPairAlias); // remove the userKeyPair, since we're interested in managed domain keys
        return aliases;
    }

    /**
     * Retrieves the private-key entry associated with an alias.
     *
     * @param alias keystore alias to look up
     * @return the private-key entry for the alias
     * @throws AcmeTpmException if the alias is missing, does not identify a private
     *                          key,
     *                          or the entry cannot be read
     */
    private KeyStore.PrivateKeyEntry getKeyStoreEntry(String alias) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new AcmeTpmException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            if (tpmKeyStore.getJavaKeyStore().getEntry(alias,
                    null) instanceof KeyStore.PrivateKeyEntry privateKeyEntry) {
                return privateKeyEntry;
            } else {
                throw new AcmeTpmException("Alias '" + alias + "' does not contain a private key.");
            }
        } catch (NoSuchAlgorithmException | UnrecoverableEntryException | KeyStoreException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    /**
     * Returns the expiration date of the X.509 certificate stored under an alias.
     *
     * @param alias keystore alias to inspect
     * @return the certificate's expiration date
     * @throws AcmeTpmException if the alias does not identify an X.509 certificate
     *                          or the entry cannot be read
     */
    public Date aliasCertExpiration(String alias) throws AcmeTpmException {
        var entry = getKeyStoreEntry(alias);
        if (entry.getCertificate() instanceof X509Certificate x509Cert) {
            return x509Cert.getNotAfter();
        } else {
            throw new AcmeTpmException("Alias '" + alias + "' does not contain an X509 certificate.");
        }
    }

    /**
     * Creates a key entry under the given alias using the configured cryptographic
     * properties.
     *
     * @param alias       alias to assign to the new key entry
     * @param cryptoProps cryptographic algorithm and key-generation settings
     * @throws AcmeTpmException if the key entry cannot be created
     */
    public void addAlias(String alias, CryptoProperties cryptoProps) throws AcmeTpmException {
        tpmKeyStore.addAlias(alias, cryptoProps);
    }

    /**
     * Deletes the keystore entry associated with an alias.
     *
     * @param alias alias of the entry to delete
     * @throws AcmeTpmException if the alias does not exist or its entry cannot be
     *                          deleted
     */
    public void deleteAlias(String alias) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new AcmeTpmException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            tpmKeyStore.getJavaKeyStore().deleteEntry(alias);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Failed to delete alias '" + alias + "': " + e.getMessage());
        }
    }

    /**
     * Returns the public and private keys stored under an alias.
     *
     * @param alias keystore alias to retrieve
     * @return the key pair associated with the alias
     * @throws AcmeTpmException if the alias does not identify a readable
     *                          private-key entry
     */
    public KeyPair getKeyPair(String alias) throws AcmeTpmException {
        var entry = getKeyStoreEntry(alias);
        return new KeyPair(entry.getCertificate().getPublicKey(), entry.getPrivateKey());
    }

    /**
     * Checks whether the keystore contains an entry for an alias.
     *
     * @param alias alias to check
     * @return {@code true} if the alias exists; otherwise {@code false}
     * @throws AcmeTpmException if the keystore cannot be queried
     */
    public boolean hasAlias(String alias) throws AcmeTpmException {
        try {
            return tpmKeyStore.getJavaKeyStore().containsAlias(alias);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Error checking alias existence: " + e.getMessage());
        }
    }

    /**
     * Returns the key pair used to identify the ACME account.
     *
     * @return the account key pair
     * @throws AcmeTpmException if the account key entry is missing or cannot be
     *                          read
     */
    public KeyPair getAccountKeyPair() throws AcmeTpmException {
        return getKeyPair(accountKeyPairAlias);
    }

    /**
     * Creates the ACME account key pair in the keystore.
     *
     * @param cryptoProps cryptographic algorithm and key-generation settings
     * @throws AcmeTpmException if the account key entry cannot be created
     */
    public void createAccountKeyPair(CryptoProperties cryptoProps) throws AcmeTpmException {
        addAlias(accountKeyPairAlias, cryptoProps);
    }

    /**
     * Checks whether the ACME account key pair exists in the keystore.
     *
     * @return {@code true} if the account key alias exists; otherwise {@code false}
     * @throws AcmeTpmException if the keystore cannot be queried
     */
    public boolean hasAccountKeyPair() throws AcmeTpmException {
        return hasAlias(accountKeyPairAlias);
    }

    /**
     * Replaces the certificate stored under an alias with the supplied certificate.
     *
     * @param alias       alias whose certificate should be replaced
     * @param certificate certificate to store
     * @throws AcmeTpmException         if the keystore entry cannot be updated
     * @throws IllegalArgumentException if the alias does not exist
     */
    public void updateCertificateForAlias(String alias, X509Certificate certificate) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new IllegalArgumentException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            tpmKeyStore.getJavaKeyStore().setEntry(alias, new KeyStore.TrustedCertificateEntry(certificate), null);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Failed to update certificate for alias '" + alias + "': " + e.getMessage());
        }
    }

    /**
     * Creates a TLS 1.3 context using the TPM-backed key store and configured trust
     * store.
     *
     * @return an initialized TLS context
     * @throws AcmeTpmException if the key managers, trust managers, or TLS context
     *                          cannot be initialized
     */
    public SSLContext getSSLContext() throws AcmeTpmException {
        try {
            // Generate the KMF from the tpmKeystore
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(tpmKeyStore.getJavaKeyStore(), null);
            var keyManagers = kmf.getKeyManagers();

            var trustManagers = getTrustManagerFactory().getTrustManagers();

            SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
            sslContext.init(keyManagers, trustManagers, new SecureRandom());
            return sslContext;
        } catch (NoSuchAlgorithmException | KeyStoreException | UnrecoverableKeyException | KeyManagementException e) {
            throw new AcmeTpmException("Failed to create SSLContext: " + e.getMessage());
        }
    }

    /**
     * Returns display information for the key and certificate stored under an
     * alias.
     *
     * @param alias keystore alias to inspect
     * @return public-certificate and private-key information for the alias
     * @throws AcmeTpmException if the key information cannot be retrieved
     */
    public KeyInformation getKeyInformationForAlias(String alias) throws AcmeTpmException {
        return tpmKeyStore.getKeyInformation(alias);
    }

    /**
     * Loads the trust store containing the issuing CA certificates and creates its
     * trust managers.
     *
     * @return trust managers initialized from the configured trust store
     * @throws AcmeTpmException if the trust store does not exist or cannot be
     *                          loaded
     */
    private TrustManagerFactory getTrustManagerFactory() throws AcmeTpmException {
        try {
            char[] trustStorePassword = keyStoreProps.trustStorePassword().toCharArray();
            var trustStore = KeyStore.getInstance("PKCS12");

            logger.debug("Loading keystore from file {}", keyStoreProps.trustStoreFile());
            var trustStoreSteam = TpmProvider.class.getResourceAsStream(keyStoreProps.trustStoreFile());

            trustStore.load(trustStoreSteam, trustStorePassword);

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);

            return tmf;

        } catch (KeyStoreException | IOException | NoSuchAlgorithmException | CertificateException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

}
