package gov.dot.faa.ang.idms.acmetpm.configuration;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

public class DomainTrackerRepository {
    private JsonMapper JSON_MAPPER = JsonMapper.builder().build();
    private Path domainTrackerFile;
    public List<DomainTracker> trackers; 

    public DomainTrackerRepository() throws AcmeTpmException {
        // Get the default location for the trackedDomain file, which is the user's home directory under .acmetpm/trackedDomins.json
        domainTrackerFile = PlatformHelper.getUserFilePath("trackedDomains.json");
        Objects.requireNonNull(domainTrackerFile, "Tracked Domains path cannot be null");
        

        if (Files.exists(domainTrackerFile) && !Files.isRegularFile(domainTrackerFile )) {
            throw new AcmeTpmException("User properties path exists but is not a regular file: " + domainTrackerFile  );
        }

        try (var trackedDomainReader = Files.newBufferedReader(domainTrackerFile  )) {
            var trackedDomainJsonArray = JSON_MAPPER.readTree(trackedDomainReader).asArray();
            for (var trackedDomainJson: trackedDomainJsonArray) {
                trackers.add(JSON_MAPPER.treeToValue(trackedDomainJson, DomainTracker.class));       
            }
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException("Unable to load tracked Domain list from " + domainTrackerFile  + ": " + e.getMessage());
        }
    }

    public List<DomainTracker> load() {
        return trackers;
    }


    // TODO: Add function on startup to ensure that the all the elements are still valid (keys, exist - bindings in place, etc.)
}
