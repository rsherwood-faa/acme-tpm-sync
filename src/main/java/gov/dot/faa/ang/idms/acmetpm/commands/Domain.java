package gov.dot.faa.ang.idms.acmetpm.commands;

import module java.base;

import org.slf4j.LoggerFactory;
import org.slf4j.Logger;

import gov.dot.faa.ang.idms.acmetpm.Main;
import picocli.CommandLine.Command;
import picocli.CommandLine.Parameters;

@Command(name="domain", description="Perform an operation on a managed domain." )
public class Domain implements PostInit {
    Logger logger = LoggerFactory.getLogger(Domain.class);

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
