package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.commands.Account;
import gov.dot.faa.ang.idms.acmetpm.commands.Domain;
import gov.dot.faa.ang.idms.acmetpm.commands.Manage;
import gov.dot.faa.ang.idms.acmetpm.commands.mixins.LoggingMixin;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.HelpCommand;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

@Command(
    name = "acmetpm", 
    mixinStandardHelpOptions = true, 
    version = "acmetpm 0.1", 
    description = "Enables management of TPM backed SSL Server keys with ACME",
    subcommands = {
        HelpCommand.class,
        Domain.class,
        Manage.class,
        Account.class,
    }
)
public class Main implements Callable<Integer> {
    @Option(names={"--server"}, description = "The URL of the ACME Server (Optional). Note that only FAA ACME servers may be used with this command.")
    String serverUrl;

    @Mixin 
    public LoggingMixin logger = new LoggingMixin();

    @Spec
    CommandSpec spec;

    private PrintWriter out() {
        return spec.commandLine().getOut();
    }

    private PrintWriter err() {
        return spec.commandLine().getErr();
    }

    // Error codes for return functions.
    public static final Integer FAIL = 1;
    public static final Integer SUCCESS = 0;

    /**
     * Function called by main to run the command. Checks to see if "--help" or "-h"
     * was called and return help message,
     * otherwise calls processCommand() to do something
     * 
     * @return
     */
    @Override
    public Integer call() throws AcmeTpmException {
        return FAIL;
    }

    /**
     * main
     * 
     * @param args
     */
    public static void main(String[] args) {
        Integer exitCode = new CommandLine(Main.class)
            .setExecutionStrategy(LoggingMixin::executionStrategy)
            .execute(args);

        System.exit(exitCode);
    }

}
