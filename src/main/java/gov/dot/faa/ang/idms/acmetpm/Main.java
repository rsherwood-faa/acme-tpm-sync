package gov.dot.faa.ang.idms.acmetpm;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.commands.Account;
import gov.dot.faa.ang.idms.acmetpm.commands.Domain;
import gov.dot.faa.ang.idms.acmetpm.commands.Manage;
import gov.dot.faa.ang.idms.acmetpm.commands.PostInit;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.HelpCommand;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParseResult;
import picocli.CommandLine.ScopeType;

@Command(name = "acmetpm", 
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
    @Option(names = {"--debug"}, description = {"Set Log level to DEBUG"}, scope = ScopeType.INHERIT)
    public boolean debug = false;

    public AcmeTpm acmeTpm;
    public PrintWriter out;
    public PrintWriter err;

    private static int globalExecutionStrategy(ParseResult pr) {
        Main root = pr.commandSpec().root().commandLine().getCommand();
        root.out = pr.commandSpec().commandLine().getOut();
        root.err = pr.commandSpec().commandLine().getErr();

        // Configure the logger first, so we can log what we need to.
        System.setProperty("org.slf4j.simpleLogger.showDateTime", "true");
        System.setProperty("org.slf4j.simpleLogger.dateTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSS");

        if (root.debug) {
            System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "debug");
        }

        // Now call the initializer for AcmeTpm
        try {
            root.acmeTpm = new AcmeTpm();
        } catch (AcmeTpmException e) {
                root.err.println("Error while trying to create AcmeTpm object: " + e.getMessage());
                return Main.FAIL;
        }

        // Check to see which actual command is being executed.
        var leafCommand = pr.asCommandLineList().getLast().getCommand();

        // If it implements the PostInit interface, initialize its acmeTpm.
        if (leafCommand instanceof PostInit) {
            try {
                root.acmeTpm.initialize();
            } catch (AcmeTpmException e) {
                root.err.println("Error while trying to initialize AcmeTpm object: " + e.getMessage());
                return Main.FAIL;
            }
        }

        return new CommandLine.RunLast().execute(pr);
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
            .setExecutionStrategy(Main::globalExecutionStrategy)
            .execute(args);

        System.exit(exitCode);
    }

}
