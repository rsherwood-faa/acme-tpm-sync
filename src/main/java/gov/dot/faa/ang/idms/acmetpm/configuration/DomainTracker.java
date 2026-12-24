package gov.dot.faa.ang.idms.acmetpm.configuration;

import module java.base;

import org.shredzone.acme4j.Order;


/**
 * 
 * DomainTracker represents a website with a domain managed with AcmeTPM. They are saved
 * to a configuration file and loaded on program startup. 
 * @param serverId
 * @param keyAlias
 * @param addresses
 * @param order
 */
public record DomainTracker(
    String serverId, // Identifier for the entity where configurations are managed (Apache vHost/IIS Server)
    String keyAlias, // Location of the PrivateKey Pair associated with the server
    ArrayList<String> addresses, // List of domains or IP addresses associated with the server
    Optional<Order> order // The ACME order for the certificate associated with this server
) {}
