package gov.dot.faa.ang.idms.acmetpm.commands;

import gov.dot.faa.ang.idms.acmetpm.Main;
import gov.dot.faa.ang.idms.acmetpm.commands.mixins.LoggingMixin;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

@Command(name="manage", description="Utilities for management of the AcmeTPM tool itself.")
public class Manage {
    @Mixin LoggingMixin logger = new LoggingMixin();

    @Command(name="dump", description="Dump information about the state of the tool.")
    private Integer infoDump() {
        return Main.SUCCESS;
    }

    @Command(name="reset", description="Remove all data managed by the tool, leaving certificates and keys intact")
    private Integer reset() {
        return Main.SUCCESS;
    }

    @Command(name="purge", description="Remove all data managed by the tool, and delete all keys and other information")
    private Integer purge(@Option(names={"-f", "--force"}) boolean forcePurge) {
        return Main.SUCCESS;
    }

}
