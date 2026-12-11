package gov.dot.faa.ang.idms.acmetpm.crypto;

import module java.base;

// Manually import because java.base has X509Certificate classes in multiple locations *eye roll*
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;

import org.slf4j.*;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;
import gov.dot.faa.ang.idms.acmetpm.config.ApplicationProperties.CryptoProperties;
import gov.dot.faa.ang.idms.acmetpm.config.ApplicationProperties.KeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.crypto.keystore.*;

public class TpmProvider {
    private static final Logger logger = LoggerFactory.getLogger(TpmProvider.class);
    private static KeyStoreProperties keyStoreProps;
    private static TpmKeyStore tpmKeyStore;

    public record KeyInformation(
            String publicCertificateInformation,
            Optional<String> privateKeyInformation // Needed for apache, but not for IIS
    // Update. apache may be able to take key and cert together
    // see https://httpd.apache.org/docs/current/mod/mod_ssl.html#sslcertificatefile
    ) {}

    public TpmProvider(KeyStoreProperties keystoreProps, PlatformHelper.OS os) throws AcmeTpmException {
        TpmProvider.keyStoreProps = keystoreProps;
        if (os == PlatformHelper.OS.Windows && keystoreProps.platformKeyStore() instanceof KeyStoreProperties.CapiKeyStoreProperties capiKeyStoreProps) {
            // On windows, we ignore the password and the jcaConfigFile, since the CAPI keystore is used and the user must be logged in to access it.
            TpmProvider.tpmKeyStore = new CapiTpmKeyStore(capiKeyStoreProps);
        } else if (os == PlatformHelper.OS.Linux && keystoreProps.platformKeyStore() instanceof KeyStoreProperties.PkcsKeyStoreProperties pkcsKeyStoreProps) {
            TpmProvider.tpmKeyStore = new PkcsTpmKeyStore(pkcsKeyStoreProps);
        } else {
            throw new AcmeTpmException("Mismatch between OS and keystore configuration.");
        }
    }

    public ArrayList<String> getAliases() throws AcmeTpmException {
        var aliases = new ArrayList<String>();
        try {
            tpmKeyStore.getJavaKeyStore().aliases().asIterator().forEachRemaining(aliases::add);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException(e.getMessage());
        }
        aliases.remove("userKeyPair"); // remove the userKeyPair, since we're interested in managed domain keys
        return aliases;
    }

    private KeyStore.PrivateKeyEntry getKeyStoreEntry(String alias) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new AcmeTpmException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            if (tpmKeyStore.getJavaKeyStore().getEntry(alias, null) instanceof KeyStore.PrivateKeyEntry privateKeyEntry) {
                return privateKeyEntry;
            } else {
                throw new AcmeTpmException("Alias '" + alias + "' does not contain a private key.");
            }
        } catch (NoSuchAlgorithmException | UnrecoverableEntryException | KeyStoreException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    public Date aliasCertExpiration(String alias) throws AcmeTpmException {
        var entry = getKeyStoreEntry(alias);
        if (entry.getCertificate() instanceof X509Certificate x509Cert) {
            return x509Cert.getNotAfter();
        } else {
            throw new AcmeTpmException("Alias '" + alias + "' does not contain an X509 certificate.");
        }
    }

    public void addAlias(String alias, CryptoProperties cryptoProps) throws AcmeTpmException {
        tpmKeyStore.addAlias(alias, cryptoProps);
    }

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

    public KeyPair getKeyPair(String alias) throws AcmeTpmException {
        var entry = getKeyStoreEntry(alias);
        return new KeyPair(entry.getCertificate().getPublicKey(), entry.getPrivateKey());
    }

    public KeyPair getUserKeyPair() throws AcmeTpmException {
        return getKeyPair("userKeyPair");
    }

    public boolean hasAlias(String alias) throws AcmeTpmException {
        try {
            return tpmKeyStore.getJavaKeyStore().containsAlias(alias);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Error checking alias existence: " + e.getMessage());
        }
    }

    public void updateCertificate(String alias, X509Certificate certificate) throws AcmeTpmException {
        try {
            if (!tpmKeyStore.getJavaKeyStore().containsAlias(alias)) {
                throw new IllegalArgumentException("Alias '" + alias + "' does not exist in the TPM keystore.");
            }
            tpmKeyStore.getJavaKeyStore().setEntry(alias, new KeyStore.TrustedCertificateEntry(certificate), null);
        } catch (KeyStoreException e) {
            throw new AcmeTpmException("Failed to update certificate for alias '" + alias + "': " + e.getMessage());
        }
    }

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

    public KeyInformation getKeyInformation(String alias) throws AcmeTpmException {
        return tpmKeyStore.getKeyInformation(alias);
    }

    /**
     * gets the Trust store containing the Issuing CA Certificates. Used by getSSLContext.
     * @return the Keystore representing the trust store containing the CA public key certificates
     * @throws AcmeTpmException if the keystore does not exist or cannot be loaded.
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
