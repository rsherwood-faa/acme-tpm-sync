package gov.dot.faa.ang.idms.acmetpm.webserver;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;
import gov.dot.faa.ang.idms.acmetpm.webserver.configs.ConfigRecord;

public sealed interface WebServerBridge permits ApacheWebServerBridge, IisWebServerBridge {
    public static WebServerBridge getBridge(PlatformHelper.OS os) {
        return switch (os) {
            case Windows -> new IisWebServerBridge();
            case Linux ->   new ApacheWebServerBridge();
        };
    }

    public List<? extends ConfigRecord> getConfigRecords() throws AcmeTpmException;
}
