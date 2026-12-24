package gov.dot.faa.ang.idms.acmetpm.webserver.configs;

import module java.base;

public record ApacheConfigRecord(
    Path configFile,
    String vHostName,
    boolean sslEnabled, // implicit @Override for interface method
    Optional<String> sslCertificateLocation,
    Optional<String> sslPrivateKeyLocation,
    Path documentRoot
) implements ConfigRecord {}
