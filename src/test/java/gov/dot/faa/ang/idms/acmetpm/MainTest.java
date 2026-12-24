package gov.dot.faa.ang.idms.acmetpm;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import picocli.CommandLine;
import picocli.CommandLine.ParseResult;
import gov.dot.faa.ang.idms.acmetpm.commands.*;

public class MainTest {
    private static Main main;
    private static CommandLine commandLine;
    private static String testUserEmail = "test.user@faa.gov";

    @BeforeAll
    static void setupCmd() {
        main = new Main();
        commandLine = new CommandLine(main);
    }

    @Test
    void testCall() {

    }

    @Test
    void commandParsing() {
        ParseResult accountCommandParse = commandLine.parseArgs("account", "--email", testUserEmail);
        Object lastCommand = accountCommandParse.asCommandLineList()
        .get(accountCommandParse.asCommandLineList().size() - 1)
        .getCommand();
        
        assertEquals(Account.class, lastCommand.getClass());
    }
}
