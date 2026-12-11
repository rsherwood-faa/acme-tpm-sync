package gov.dot.faa.ang.idms.acmetpm.commands;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.Main;
import gov.dot.faa.ang.idms.acmetpm.commands.mixins.LoggingMixin;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Parameters;

@Command(name="domain", description="Perform an operation on a managed domain." )
public class Domain {
    @Mixin LoggingMixin logger = new LoggingMixin();

    @Parameters(description="Space separted list of domains to operate on.")
    private List<String> domains;

    @Command(name="add", description="Add a new domain to the managed domain list, and obtain a certificate")
    public Integer addDomain() {
        return Main.SUCCESS;
    }

    @Command(name="update", description="Request an updated certificate for a managed domain, if allowed")
    public Integer updateDomain() {
        return Main.SUCCESS;
    }
    
    @Command(name="remove", description="Remove a domain from the managed domain list, optionally revoking the certificate.")
    public Integer removeDomain() {
        return Main.SUCCESS;
    }

    @Command(name="list", description="List all managed domains")
    public Integer listDomains() {
        return Main.SUCCESS;
    }

    @Command(name="info", description="Provide information about a managed domain, or (-all)")
    public Integer domainInfo() {
        return Main.SUCCESS;
    }


}
