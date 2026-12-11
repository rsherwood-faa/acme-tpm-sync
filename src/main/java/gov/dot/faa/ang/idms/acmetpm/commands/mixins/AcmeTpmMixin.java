package gov.dot.faa.ang.idms.acmetpm.commands.mixins;

import module java.base;

import org.slf4j.*;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpm;
import gov.dot.faa.ang.idms.acmetpm.Main;
import picocli.CommandLine.Mixin;

/**
 * This is a mixin that initializes the AcmeTPM Account Key for commands that need it.
 * AcmeTpmMixin
 */
public class AcmeTpmMixin {
    @Mixin LoggingMixin logger = new LoggingMixin();

    AcmeTpm acmeTpm;

    public void initializeAcmeTpm() {
        logger.debug("Intializing the AcmeTPM");
        try {
            acmeTpm = new AcmeTpm();
            if (acmeTpm.userKeyExists()) {
                acmeTpm.initialize();
            } else {
                System.err.println("The user key does not exist on the TPM. run \"setup\".");
                System.exit(Main.FAIL);
            }
        } catch (Exception e) {
            System.err.println("Could not initialize TPM: " + e.getMessage());
            System.exit(Main.FAIL);
        }
    }
}
