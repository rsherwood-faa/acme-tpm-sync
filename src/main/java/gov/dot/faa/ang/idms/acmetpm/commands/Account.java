package gov.dot.faa.ang.idms.acmetpm.commands;

import module java.base;

import org.jspecify.annotations.NonNull;
import org.slf4j.LoggerFactory;
import org.slf4j.Logger;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.Main;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;


@Command(name="account", description="Perform Operations on the ACME account")
public class Account implements Callable<Integer>{
    private Logger logger = LoggerFactory.getLogger(Account.class);

    private Main parent;

    @Override
    public Integer call() {
        var statusMap = parent.acmeTpm.getAccountInfo();

        for (var key: statusMap.keySet()) {
            statusMap.get(key).ifPresentOrElse(
                value   -> parent.out.println(key + " : " + value), 
                ()      -> parent.out.println(key + " not present")
            );
        }

        return Main.SUCCESS;
    }

    @Command(name="register", description="Register an Acme Account")
    int registerAcmeAccount(
        @Option(names={"--email"}, description="The email address of the device admin.")
        @NonNull String email,

        @Option(names={"--eab-key-id"}, description="The External Account Binding provided to your sponsor")
        @NonNull String eabKeyId,

        @Option(names={"--eab-key"}, description="The EAB HMAC Key provided to your sponsor.")
        @NonNull String eabKey
    ) {
        try {
            logger.debug("Creating acmeTPM instance with with account email " + email);
            parent.acmeTpm.createAcmeAccount(email, eabKeyId, eabKey);
            return Main.SUCCESS;
        } catch (AcmeTpmException e) {
            return Main.FAIL;
        }
    }



}
