package gov.dot.faa.ang.idms.acmetpm.crypto.keystore;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.CryptoProperties;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider.KeyInformation;

public sealed interface TpmKeyStore permits CapiTpmKeyStore, PkcsTpmKeyStore {
    public void initialize() throws AcmeTpmException;
    public KeyStore getJavaKeyStore() throws AcmeTpmException;
    public void addAlias(String alias, CryptoProperties cryptoProps) throws AcmeTpmException;
    public KeyInformation getKeyInformation(String alias) throws AcmeTpmException;
}
