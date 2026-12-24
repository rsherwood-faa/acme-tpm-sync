package gov.dot.faa.ang.idms.acmetpm.crypto.keystore;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties.PkcsKeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider.KeyInformation;

import module java.base;

import org.pkcs11.jacknji11.*;
import org.pkcs11.jacknji11.jna.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Utility class providing access to the PKCS11 primitives. Needed only for pkcs11 path
 * Example paths: 
 * token: "pkcs11:model=NitroTPM;manufacturer=AMZN;serial=0000000000000000;token=label"
 * private key: "pkcs11:model=NitroTPM;manufacturer=AMZN;serial=0000000000000000;token=label;id=%75%73%65%72%4B%65%79%50%61%69%72;type=private"
 * public key: "pkcs11:model=NitroTPM;manufacturer=AMZN;serial=0000000000000000;token=label;id=%75%73%65%72%4B%65%79%50%61%69%72;object=userKeyPair;type=cer"
 */
public final class Pkcs11PathUtil {
    private static final Logger logger = LoggerFactory.getLogger(Pkcs11PathUtil.class);
    private final CK_TOKEN_INFO ckTokenInfo;
    private final Long acmeSlotID;

    // A record containing all the data necessary to generate the PKCS11 path
    private record Pkcs11PathElements(
        String model,
        String manufacturer,
        String serial,
        String token,
        String id,
        String object,
        String certType,
        String keyType
    ) {}

    /**
     * Constructer
     * @param Accepts a string representing the key ID
     */
    public Pkcs11PathUtil(PkcsKeyStoreProperties pkcsProperties) throws AcmeTpmException {        
        try {
            C.NATIVE = new JNA(pkcsProperties.tokenLibraryPath());
            CE.Initialize();


        } catch (CKRException e) {
            logger.debug("Ignoring non-fatal error CRYPTOKI_ALREADY_INITIALIZED");
        }

        // Get list of slots
        long[] slotList = CE.GetSlotList(true);

        // Initialize a slotID
        Long tmpSlotID = null;

        // Iterate through the slots
        CK_SLOT_INFO cksInfo = new CK_SLOT_INFO();
        for (long slot: slotList) {
            CE.GetSlotInfo(slot, cksInfo);
            // we're looking for the one with the description matching the label
            if (String.valueOf(cksInfo.slotDescription).strip().equals(pkcsProperties.tokenLabel())) {
                tmpSlotID = slot;
            }
        }

        if (tmpSlotID == null) {
            throw new AcmeTpmException("Unable to locate slot with label " + pkcsProperties.tokenLabel());
        } else {
            acmeSlotID = tmpSlotID;
        }

        ckTokenInfo = new CK_TOKEN_INFO();        
    }

    /**
     * Returns the data elements that must be assembled into the key and cert Path for apache
     * @param keyID the identifier of the key
     * @return a record containing the elements of the keypath based on the token
     */
    public KeyInformation buildPaths(String keyIDString) throws AcmeTpmException {
        if (acmeSlotID == null) {
            throw new AcmeTpmException("Called buildPaths on uninitialzed token.");
        }
    
        CE.GetTokenInfo(acmeSlotID, ckTokenInfo);
        var pathElements = new Pkcs11PathElements(
            String.valueOf(ckTokenInfo.model).strip(), 
            String.valueOf(ckTokenInfo.manufacturerID).strip(), 
            String.valueOf(ckTokenInfo.serialNumber).strip(), 
            String.valueOf(ckTokenInfo.label).strip(), 
            HexFormat.ofDelimiter("%").formatHex(keyIDString.getBytes()), 
            "userKeyPair",
            "private",
            "cert"
        );

        String publicCertId = new StringBuilder()
            .append("pkcs11:")
            .append("model=" + pathElements.model + ";")
            .append("manufacturer=" + pathElements.manufacturer + ";")
            .append("serial=" + pathElements.serial + ";")
            .append("token=" + pathElements.token + ";")
            .append("object=" + pathElements.object + ";")
            .append("type=" + pathElements.keyType + ";")
            .toString();

        String privateKeyID = new StringBuilder()
            .append("pkcs11:")
            .append("model="+ pathElements.model + ";")
            .append("manufacturer=" + pathElements.manufacturer + ";")
            .append("serial=" + pathElements.serial + ";")
            .append("token=" + pathElements.token + ";")
            .append("id=" + pathElements.id + ";")
            .append("type=" + pathElements.keyType)
            .toString();
        
        return new KeyInformation(publicCertId, Optional.of(privateKeyID));

    }





}
