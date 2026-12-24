package gov.dot.faa.ang.idms.acmetpm.crypto;

import module java.base;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.*;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties;

public class CertificateUtility {
    private static final Logger logger = LoggerFactory.getLogger(CertificateUtility.class);
    private static ApplicationProperties.CryptoProperties cryptoProperties;
    private static final Integer ACCOUNT_CERTIFICATE_LIFETIME_YEARS = 10;
    
    public CertificateUtility(ApplicationProperties.CryptoProperties properties) {
        CertificateUtility.cryptoProperties = properties;
    }


    /**
     * This function creates the self-signed certificate for the Account Key. It is only need so that the 
     * KeyPair if visible to Java. It is not signed by EJBCA.
     * @param userKeyPair the Account Key
     * @return 
     * @throws AcmeTpmException
     */
    public X509Certificate AccountCertificateCreator(KeyPair userKeyPair) throws AcmeTpmException {
        try {
            X500Name distinguishedName = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, "Self").build();
            X509CertificateHolder certHolder = new X509v3CertificateBuilder(
                    distinguishedName, // Issuer NAme
                    new BigInteger("1"), // Serial Number
                    Date.from(Instant.now()), // notBefore - now
                    Date.from(Instant.now().plus(Duration.ofDays(365 * ACCOUNT_CERTIFICATE_LIFETIME_YEARS))), // notAfter 
                    distinguishedName, // Subject Name
                    SubjectPublicKeyInfo.getInstance(userKeyPair.getPublic().getEncoded())) // Public Key
            .build(new JcaContentSignerBuilder(cryptoProperties.certSigAlgorithm()).build(userKeyPair.getPrivate()));

            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(certHolder);
            return cert;
        } catch (OperatorCreationException | CertificateException e) {
            throw new AcmeTpmException("Error generating Account Certificate", e);
        }  
        
    }

    private X500Name getX500Name(String userEmail) throws AcmeTpmException {
        var distinguishedNameBuilder = new X500NameBuilder(BCStyle.INSTANCE);

        distinguishedNameBuilder.addRDN(BCStyle.C, "US");
        distinguishedNameBuilder.addRDN(BCStyle.ST, "District of Columbia");
        distinguishedNameBuilder.addRDN(BCStyle.L, "Washington");
        distinguishedNameBuilder.addRDN(BCStyle.O, "Federal Aviation Administration");
        distinguishedNameBuilder.addRDN(BCStyle.CN, userEmail + "--" + getHostname());
        var distinguishedName = distinguishedNameBuilder.build();

        logger.debug("Built SubjectDN of {}", distinguishedName.toString());
        return distinguishedName;
    }

    private String getHostname() throws AcmeTpmException {
        try {
            return InetAddress.getLocalHost().getCanonicalHostName();
        } catch (UnknownHostException e) {
            throw new AcmeTpmException("Unable to determine hostname when trying to create the UserCertRequest: " + e.getLocalizedMessage());
        }
    }

    private Extensions getSubjectAlternativeNamesExtension(String userEmail) throws AcmeTpmException {
        try {
            var subjectAltName = new GeneralNames(new GeneralName(GeneralName.rfc822Name, userEmail));
            var sanExtensionGenerator = new ExtensionsGenerator();
            sanExtensionGenerator.addExtension(Extension.subjectAlternativeName, false, subjectAltName);
            return sanExtensionGenerator.generate();
        } catch (IOException e) {
            throw new AcmeTpmException("Unable to generate SAN for UserCertRequest: " + e.getLocalizedMessage());
        }
    }

    public byte[] getRequestForOrder(String domain, KeyPair keypair) throws AcmeTpmException {
        var request = createCertRequest(keypair, domain, true);
        
        try {
            return request.getEncoded();
        } catch (IOException e) {
            throw new AcmeTpmException("Failed to create a Certificate Request: " + e.getMessage());
        }

    }

    
    /**
     * Generates a PKCS10 Certificate request and returns it to the caller.
     * @param alias - the alias corresponding to the keypair for which the request will be generated.
     * @return Signed Certificate Request
     * @throws AcmeTpmException
     */
    private PKCS10CertificationRequest createCertRequest(KeyPair keyPair, String commonName, boolean includeBaseDN) throws AcmeTpmException {
        logger.debug("Attempting to build CSR for {}", commonName);

        // Build the distinguished name 
        var distinguishedNameBuilder = new X500NameBuilder(BCStyle.INSTANCE);
        distinguishedNameBuilder.addRDN(BCStyle.CN, commonName);
        logger.debug("Built SubjectDN of {}", distinguishedNameBuilder.build().toString());

        // Build subjectAltName
        var subjectAlternativeName = new GeneralNamesBuilder().addName(new GeneralName(GeneralName.rfc822Name, commonName)).build();
        logger.debug("Built SAN of {}", subjectAlternativeName.toString());

        // Add Cert Policy OID
        var medDevHwOID = "1.3.27.16.1.1.0.8";
        PolicyInformation policyInformation = new PolicyInformation(new ASN1ObjectIdentifier(medDevHwOID));
        CertificatePolicies certificatePolicies = new CertificatePolicies(policyInformation);

        try {
            PKCS10CertificationRequest request = new JcaPKCS10CertificationRequestBuilder(
                    distinguishedNameBuilder.build(),
                    keyPair.getPublic()
                )
                .addAttribute(Extension.subjectAlternativeName, subjectAlternativeName)
                .addAttribute(Extension.certificatePolicies, certificatePolicies)
                .build(
                    new JcaContentSignerBuilder(cryptoProperties.certSigAlgorithm()).build(keyPair.getPrivate())
                );
            return request;
        } catch (OperatorCreationException e) {
            throw new AcmeTpmException("Unable to create certificate request for " + commonName + ": " + e.getMessage());
        }
    }

}
