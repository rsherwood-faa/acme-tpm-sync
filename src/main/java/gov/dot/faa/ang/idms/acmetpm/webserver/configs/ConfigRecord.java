package gov.dot.faa.ang.idms.acmetpm.webserver.configs;

public sealed interface ConfigRecord permits IISConfigRecord, ApacheConfigRecord {
    public boolean sslEnabled();

}
