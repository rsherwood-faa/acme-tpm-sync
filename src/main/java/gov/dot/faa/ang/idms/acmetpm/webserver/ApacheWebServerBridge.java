package gov.dot.faa.ang.idms.acmetpm.webserver;

import module java.base;

import com.stackify.apache.ConfigNode;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.webserver.apache.ApacheConfigManager;
import gov.dot.faa.ang.idms.acmetpm.webserver.configs.ApacheConfigRecord;

/**
 * ApacheWebServerBridge
 */
public final class ApacheWebServerBridge implements WebServerBridge {
    private static ApacheConfigManager apacheConfigManager;
    private static ArrayList<ApacheConfigRecord> vHosts = new ArrayList<>();

    public ApacheWebServerBridge() {

    }

    @Override
    public List<ApacheConfigRecord> getConfigRecords() throws AcmeTpmException {
        apacheConfigManager = new ApacheConfigManager(findApacheConfigRoot());
        for (var fileConfig : apacheConfigManager.fileConfigs) {
            for (var configNode : fileConfig.configNodes()) {
                if (configNode.getName().equals("VirtualHost")) {
                    vHosts.add(getVHostConfig(fileConfig.filePath(), configNode));
                }
            }
        }

        return vHosts;

    }

    private Path findApacheConfigRoot() throws AcmeTpmException {
        return Path.of("");
    }

    private static ApacheConfigRecord getVHostConfig(Path configFilePath, ConfigNode configNode) throws AcmeTpmException {
        if (!configNode.getName().equals("VirtualHost")) {
            throw new AcmeTpmException("Invalid ConfigNode type passed to getVHostConfig: " + configNode.getName());
        }

        var vHostName = configNode.getContent();
        var sslEnabled = false;
        Optional<String> sslCertLocation = Optional.empty();
        Optional<String> sslKeyLocation = Optional.empty();
        var docRoot = Path.of("");

        for (var node: configNode.getChildren()) {
            if (node.getName().equals("SSLEngine") && node.getContent().equals("On")) {
                sslEnabled = true;
            } else if (node.getName().equals("SSLCertificateFile")) {
                sslCertLocation = Optional.of(node.getContent());
            } else if (node.getName().equals("SSLCertificateKeyFile")) {
                sslKeyLocation = Optional.of(node.getContent());
            } else if (node.getName().equals("DocumentRoot")) {
                docRoot = Path.of(node.getContent());
            }
        }

        return new ApacheConfigRecord(configFilePath, vHostName, sslEnabled, sslCertLocation, sslKeyLocation, docRoot);
    }

    public static void PublishChallenge(String siteID, String token, String authorization) throws AcmeTpmException {
        for (var vHost: vHosts.stream().filter(vHost -> vHost.vHostName().equals(siteID)).toList()){
            ChallengePublisher.createAuthzFile(vHost.documentRoot(), token, authorization);
        }
    }

    public static void CleanupChallenge(String siteID, String token) throws AcmeTpmException {
        for (var vHost: vHosts.stream().filter(vHost -> vHost.vHostName().equals(siteID)).toList()){
            ChallengePublisher.deleteAuthzFile(vHost.documentRoot(), token);
        }
        
    }
}
