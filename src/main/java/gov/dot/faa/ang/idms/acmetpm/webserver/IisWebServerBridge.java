package gov.dot.faa.ang.idms.acmetpm.webserver;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.webserver.configs.IISConfigRecord;
import gov.dot.faa.ang.idms.acmetpm.webserver.iis.IisConfigReader;

/**
 * IisWebServerBridge
 */
public final class IisWebServerBridge implements WebServerBridge {

    @Override
    public List<IISConfigRecord> getConfigRecords() throws AcmeTpmException {
        try {
            return IisConfigReader.readConfig();
        } catch (Throwable e) {
            throw new AcmeTpmException("Error reading IIS configuration: " + e.getMessage());
        }
    }
}
