package gov.dot.faa.ang.idms.acmetpm.commands;

import module java.base;

import org.jspecify.annotations.NonNull;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpm;
import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.Main;
import gov.dot.faa.ang.idms.acmetpm.commands.mixins.LoggingMixin;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;


@Command(name="account", description="Perform Operations on the ACME account")
public class Account implements Callable<Integer>{
    @Option(names={"--email"}, description="The email address of the device admin.")
    @NonNull String email;

    @Option(names={"--eab-key-id"}, description="The External Account Binding provided to your sponsor")
    @NonNull String eabKeyId;

    @Option(names={"--eab-key"}, description="The EAB HMAC Key provided to your sponsor.")
    @NonNull String eabKey;

    @Option(names={"--eab-alg"}, description="The EAB HMAC Key algorithm.")
    @NonNull String eabAlgorithm;

    @Mixin LoggingMixin logger = new LoggingMixin();

    private AcmeTpm acmeTpm;

    @Override
    public Integer call() throws AcmeTpmException {
        logger.debug("Creating acmeTPM instance with with account email " + email);
        acmeTpm  = new AcmeTpm(email);
        

        return (Main.SUCCESS);
    }

    @Command(name="register", description="Register an Acme Account")
    int registerAcmeAccount() {
        return Main.SUCCESS;
    }



}
