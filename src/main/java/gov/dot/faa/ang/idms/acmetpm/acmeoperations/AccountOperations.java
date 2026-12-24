package gov.dot.faa.ang.idms.acmetpm.acmeoperations;

import module java.base;

import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Login;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.exception.AcmeException;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider;

public class AccountOperations {
    /**
     * A record to help collect application data
     * AccountRequestData
     * @param contactEmail
     * @param eabKid
     * @param eabKey
     */
    public record AccountRequestData(
        String contactEmail,
        String eabKid,
        String eabKey
    ) {}

    public static Account getUserAccountWithKeys(KeyPair accountKeyPair, Session acmeSession) throws AcmeTpmException {
        try {
            return new AccountBuilder()
                    .onlyExisting()
                    .agreeToTermsOfService()
                    .useKeyPair(accountKeyPair)
                    .createLogin(acmeSession)
                    .getAccount();
        } catch (AcmeException e) {
            throw new AcmeTpmException("Error trying to get Account with KeyPair: " + e.getMessage());
        }
    }

    /**
     * Gets the user account. Create it if it doesn't exist
     * 
     * @return
     * @throws AcmeTpmException
     */
    public static Account getUserAccount(ApplicationProperties.AcmeProperties acmeProperties, TpmProvider tpmProvider, Session acmeSession) throws AcmeTpmException {
        Login acmeLogin;

        // Throw an exception immediately if we don't have an account URL or Account KeyPair
        if (acmeProperties.accountURL().isEmpty() && !tpmProvider.hasAccountKeyPair()) {
            throw new AcmeTpmException("Called getUserAccount(), but missing account URL and account KeyPair");
        }

        // If we're just missing the account URL, retrieve it with the KeyPair
        if (acmeProperties.accountURL().isEmpty() && tpmProvider.hasAccountKeyPair()) {
            try {
                acmeLogin = new AccountBuilder()
                                .onlyExisting()
                                .agreeToTermsOfService()
                                .useKeyPair(tpmProvider.getAccountKeyPair())
                                .createLogin(acmeSession);
            } catch (AcmeException e) {
                throw new AcmeTpmException("Error when trying to retrive ACME account in getUserAccount", e);
            }
        } else {
            // If we've got the URL and Keypair, Confirm they are correct by trying to use them to Log in.
            acmeLogin = acmeSession.login(
                acmeProperties.accountURL().get(), // In this branch we know the Optional is not empty, so we can safely unwrap
                tpmProvider.getAccountKeyPair());
        }

        // return the account from the Login if we managed to get one.
        return acmeLogin.getAccount();
    }



    /**
     * Request user account from Acme Server - if the account already exists, the
     * existing account will be returned.
     * 
     * @param email
     * @return an Account object representing the user account
     * @throws AcmeTpmException
     */
    public static Account requestAcmeAccount(String contactEmail, String eabKid, String eabKey, 
                                                TpmProvider tpmProvider, Session acmeSession) throws AcmeTpmException {

        AccountBuilder accountBuilder = new AccountBuilder()
                .agreeToTermsOfService()
                .useKeyPair(tpmProvider.getAccountKeyPair())
                .addEmail(contactEmail)
                .withKeyIdentifier(eabKid, eabKey);
        
        try {
            return accountBuilder.create(acmeSession);
        } catch (AcmeException e) {
            throw new AcmeTpmException("Unable to create account: " + e.getMessage());
        }
    }

    // TODO: changeKey

    // TODO: Update/replace/remove contact?

}
