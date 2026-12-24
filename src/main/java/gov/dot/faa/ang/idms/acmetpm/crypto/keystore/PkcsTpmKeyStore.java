package gov.dot.faa.ang.idms.acmetpm.crypto.keystore;

import module java.base;

import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.CryptoProperties;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties.PkcsKeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.crypto.CertificateUtility;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider.KeyInformation;


/** 
 * Class to encapsulate cryptographic functionality for a TPM-backed PKCS11 keystore for ACME
 * 
 * @author robert.sherwood@credentive.com
 * 
 */
public final class PkcsTpmKeyStore implements TpmKeyStore {
    private static final Logger logger = LoggerFactory.getLogger(PkcsTpmKeyStore.class);
    

    private static Provider tpmProvider; // Used for key generation, storage and private key operations
    private KeyStore tpmKeyStore;
    private PkcsKeyStoreProperties pkcsProps;
    
    /**
     * This class encapsulates the behavior of the TPM backed PKCS11 token and
     * provides utility functions for key and certificate management.
     *
     * @param tokenPassword The user PIN or password to unlock the token.
     * @throws AcmeTpmException
     */
    public PkcsTpmKeyStore(PkcsKeyStoreProperties pkcsProps) throws AcmeTpmException {
        try {
            logger.debug("Called Pkcs11TpmProvider()");

            logger.debug("Checking passed parameters");


            logger.debug("Loading BouncyCastle Provider");

            logger.debug("Loading TPM PKCS11 Provider");
            logger.debug("Loading SunPKCS11 configuration from {}", pkcsProps.jcaConfigFile());
            tpmProvider = Security.getProvider("SunPKCS11").configure("/" + pkcsProps.jcaConfigFile());
            Security.addProvider(tpmProvider);

            logger.debug("Loading Keystore from TPM backed token.");
            this.tpmKeyStore = KeyStore.getInstance("PKCS11-TpmAccelerator", tpmProvider);
            this.tpmKeyStore.load(null, pkcsProps.tokenPassword().toCharArray());
        } catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException ex) {
            throw new AcmeTpmException(ex.getMessage());
        }
    }

    @Override
    public void initialize() throws AcmeTpmException {
        // No additional initialization needed for PKCS11 token
    }

    @Override
    public KeyStore getJavaKeyStore() throws AcmeTpmException {
        return tpmKeyStore;
    }

    /**
     * Generates and stores a key pair for an alias. If the keypair already exists, return silently.
     * 
     * @param alias the dns name for the host
     * @return The keypair for that alias if it exists in the keystore
     * @throws AcmeTpmException if the attempt to retrieve or create the keypair fails
     */
    @Override 
    public void addAlias(String alias, CryptoProperties cryptoProps) throws AcmeTpmException {
        logger.debug("Calling getaliasKeyPair for {}", alias);
        try {
            if (this.tpmKeyStore.containsAlias(alias)) {
                logger.debug("Keypair for {} already exists.", alias);
            } else { // If it doesn't exist, create and return it.
                logger.debug("No keypair in keystore for {}, creating it.", alias);
                KeyPair keyPair = newKeyPair(cryptoProps);
                logger.debug("KeyPair successfully created, storing in token...");
                storeKeyPair(alias, keyPair, cryptoProps);
                logger.debug("Keypair successfully stored, returning.");
            }
        } catch (Exception e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    /**
     * Returns the pkcs11 paths for a private key and certificate pair stored in the TPM backed token
     * @param The alias name corresponding the the keypair alias
     * @return a Hashmap containing the private and public pkcs11 paths for the private and public keys.
     */
    public KeyInformation getKeyInformation(String alias) throws AcmeTpmException {
        // Initialize the PKCS11 utility
        var pkcs11Util = new Pkcs11PathUtil(pkcsProps);

        // Get the pkcs11 paths
        return pkcs11Util.buildPaths(alias);
    }


    /**
     * private class to create a keypair in the virtual token
     * @return a KeyPair
     * @throws AcmeTpmException
     */
    private KeyPair newKeyPair(CryptoProperties cryptoProps) throws AcmeTpmException {
        logger.debug("Attempting to create new {}  keys.", cryptoProps.keypairAlgorithm());
        KeyPair keyPair = switch (cryptoProps.keypairAlgorithm()) {
            case "EC" -> generateEC(cryptoProps.ecParameterSpec());
            case "RSA" -> generateRSA(cryptoProps.rsaKeySize());
            default -> throw new AcmeTpmException("Unsupported Key Algorithm requested: " + cryptoProps.keypairAlgorithm());
        };
        return keyPair;
    }

    private KeyPair generateEC(Optional<String> ecParameterSpecOptional) throws AcmeTpmException {
        var ecParameterSpec = ecParameterSpecOptional.orElseThrow(
            () -> new AcmeTpmException("Tried to generate EC key without proving ecParameterSpec"));
        try {
            KeyPairGenerator kpGen;
            kpGen = KeyPairGenerator.getInstance("EC", tpmProvider);
            kpGen.initialize(new ECGenParameterSpec(ecParameterSpec), new SecureRandom());
            logger.debug("Keypair successfully created, returning");
            return kpGen.generateKeyPair();
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException ex) {
            throw new AcmeTpmException(ex.getMessage());
        }
    }

    private KeyPair generateRSA(Optional<Integer> rsaKeySizeOptional) throws AcmeTpmException {
        var rsaKeySize = rsaKeySizeOptional.orElseThrow(
            () -> new AcmeTpmException("Tried to generate RSA key without proving rsaKeySize"));
        try {
            KeyPairGenerator kpGen;
            kpGen = KeyPairGenerator.getInstance("RSA", tpmProvider);
            kpGen.initialize(new RSAKeyGenParameterSpec(rsaKeySize, new BigInteger("65537")), new SecureRandom());
            logger.debug("Keypair successfully created, returning");
        return kpGen.generateKeyPair();
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException ex) {
            throw new AcmeTpmException(ex.getMessage());
        }
    }

    /**
     * Stores a keypair in the TPM backed token. Generates a self-signed certificate which shouldn't be used for real.
     * @param alias the desired alias for the keypair this should be either the USER_ALIAS, or the alias name identifying the web server or certificates.
     * @param keyPair the keypair to store
     * @throws AcmeTpmException if the storage of the keypair fails.
     */
    private void storeKeyPair(String alias, KeyPair keyPair, CryptoProperties cryptoProps) throws AcmeTpmException {
        try {
            if (this.tpmKeyStore.containsAlias(alias)) {
                logger.error("Called storeKeyPair for {} which already exists in the keyStore. This should not happen", alias);
                throw new AcmeTpmException("KeyPair with alias " + alias + " already exists");
            } else {
                logger.debug("Generating self-signed certificate for {}", alias);
                
                var cert = new CertificateUtility(cryptoProps).AccountCertificateCreator(keyPair);

                logger.debug("Certificate created, storing under alias {}", alias);
                this.tpmKeyStore.setKeyEntry(alias, keyPair.getPrivate(), pkcsProps.tokenPassword().toCharArray(), new X509Certificate[]{cert});
            }
        } catch (KeyStoreException | AcmeTpmException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

}
