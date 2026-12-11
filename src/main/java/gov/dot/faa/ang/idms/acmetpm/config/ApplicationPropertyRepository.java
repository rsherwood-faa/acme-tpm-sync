package gov.dot.faa.ang.idms.acmetpm.config;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;
import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.dataformat.toml.TomlMapper;

public class ApplicationPropertyRepository {
    private static ApplicationProperties applicationProperties;
    private static PlatformHelper.OS os;

    // Initialize the static Properties as empty json nodes.
    private static JsonNode basePropertiesJson = Objects.requireNonNull(JsonNodeFactory.instance.objectNode());
    private static JsonNode userPropertiesJson = Objects.requireNonNull(JsonNodeFactory.instance.objectNode());
    // Our properties are stored in TOML format, so we need a TOML mapper to read and write them. We use Jackson's TOML module for this.
    private static final TomlMapper TOML_MAPPER = Objects.requireNonNull(TomlMapper.builder().build());
    // User properties are stored in a JSON file, so we need a JSON mapper to read and write them. We use Jackson's JSON module for this.
    private static final JsonMapper JSON_MAPPER = Objects.requireNonNull(JsonMapper.builder().build());

    /**
     * Initialize the ApplicationPropertyRepository by loading the base properties from the acmetpm.toml file, 
     * the platform properties from the propsWindows.toml or propsLinux.toml file, and the user properties from the userProperties.json file. 
     * The user properties are merged with the base and platform properties, with base/platform properties taking precedence.
     * 
     * @param os
     * @throws AcmeTpmException
     */
    public ApplicationPropertyRepository(PlatformHelper.OS os) throws AcmeTpmException {
        os = Objects.requireNonNull(os, "OS cannot be null");

        basePropertiesJson = Objects.requireNonNull(TOML_MAPPER.readerForUpdating(readBaseToml()).readValue(readPlatformToml(os)));
        userPropertiesJson = getUserProperties(os);

        JsonNode mergedProps = basePropertiesJson;
        if (userPropertiesJson == null || userPropertiesJson.isNull()) {
            // After loading user properties, we merge in the base properties.
            // This allows us to prevent users from maliciously changing the base properties, while still allowing them to override certain values in their user properties.
            // Finally, if the base properties are updated in a future version of the application, we will still have the base properties in the user properties file, so we can merge them in and not lose any user overrides.
            mergedProps = Objects.requireNonNull(TOML_MAPPER.readerForUpdating(userPropertiesJson).readValue(basePropertiesJson));
        }
        
        applicationProperties = Objects.requireNonNull(TOML_MAPPER.treeToValue(mergedProps, ApplicationProperties.class));
    }

    /**
     * "Loads" the application properties from the repository. In this case, it simply returns the in-memory applicationProperties object.
     * @return
     */
    public ApplicationProperties load() {
        return applicationProperties;
    }

    /**
     * @return
     * @throws AcmeTpmException
     */
    private static JsonNode readBaseToml() throws AcmeTpmException {
        try (var defaultPropertyStream = ApplicationProperties.class.getResourceAsStream("/acmetpm.toml")) {
            if (defaultPropertyStream != null 
                && TOML_MAPPER.readTree(defaultPropertyStream) instanceof JsonNode defaultJsonNode 
                && !defaultJsonNode.isNull()) 
            {
                return defaultJsonNode;
            } else {
                throw new AcmeTpmException("Corrupt acmeTpm.toml read as Null JsonNode or other issue.");
            }
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException("Unable to build default properties from toml: " + e.getMessage());
        }
    }

    /**
     * @return
     * @throws AcmeTpmException
     */
    private static JsonNode readPlatformToml(PlatformHelper.OS os) throws AcmeTpmException {
        String osFileName = switch (os) {
            case Windows -> "/propsWindows.toml";
            case Linux -> "/propsLinux.toml";
        };

        try (var osFileReader = ApplicationProperties.class.getResourceAsStream(osFileName)) {
            if (osFileReader == null) {
                throw new AcmeTpmException("Missing platform properties resource: " + osFileName);
            }

            if (TOML_MAPPER.readTree(osFileReader) instanceof JsonNode osJsonNode 
                && !osJsonNode.isNull()) 
            {
                return osJsonNode;
            } else {
                throw new AcmeTpmException("Corrupt "+ osFileName + " read as Null JsonNode or other issue.");
            }
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException(
                    "Unable to build platform properties from " + osFileName + ": " + e.getMessage());
        }
    }

    /**
     * @return
     * @throws AcmeTpmException
     */
    private static JsonNode getUserProperties(PlatformHelper.OS os) throws AcmeTpmException {
        var userPropsPath = getUserPropertiesPath(os);
        try (var userPropsReader = Files.newBufferedReader(userPropsPath)) {
            if (TOML_MAPPER.readTree(userPropsReader) instanceof JsonNode userJsonNode 
                && !userJsonNode.isNull()) 
            {
                return userJsonNode;
            } else {
                throw new AcmeTpmException("Corrupt userProperties.json read as Null JsonNode or other issue.");
            }
        } catch (IOException | JacksonException e) {
            throw new AcmeTpmException(
                    "Unable to build user properties from " + userPropsPath + ": " + e.getMessage());
        }

    }


    /**
     * Saves the provided ApplicationProperties to the user properties file if they are different from the current properties.
     * Since it checks first, it is idempotent and can be called multiple times without overwriting the file unnecessarily.
     * @param newProps the new ApplicationProperties to save to the user properties file.
     * @throws AcmeTpmException
     */
    public void save(ApplicationProperties newProps) throws AcmeTpmException {
        Objects.requireNonNull(newProps, "newProps cannot be null");

        // Only write the file if user properties are different from the initialized value
        if (!newProps.equals(applicationProperties)) {
            try (var writer = Files.newBufferedWriter(getUserPropertiesPath(os))) {
                // write the user properties to the user properties file in JSON format, since that's what we read them in as.
                JSON_MAPPER.writeValue(writer, userPropertiesJson);

                // if the write was successful, update the in-memory applicationProperties to the newProps
                applicationProperties = newProps;
            } catch (IOException e) {
                throw new AcmeTpmException("Unable to write user properties file: " + e.getMessage());
            }
        };
    }

    /**
     * @param os
     * @return
     * @throws AcmeTpmException
     */
    private static Path getUserPropertiesPath(PlatformHelper.OS os) throws AcmeTpmException {
        // Get the default location for the user properties file, which is in the user's home directory under .acmetpm/userProperties.json
        var homePath = PlatformHelper.getHomePath(os).resolve(".acmetpm").resolve("userProperties.json");
        Objects.requireNonNull(homePath, "User properties path cannot be null");

        // If the path exists but is not a regular file, throw an exception
        if (Files.exists(homePath) && !Files.isRegularFile(homePath)) {
            throw new AcmeTpmException("User properties path exists but is not a regular file: " + homePath);
        }

        // if the file doesn't exist, create it.
        if (!Files.exists(homePath)) {
            try {
                Files.createDirectories(homePath.getParent());
                Files.createFile(homePath);
            } catch (IOException e) {
                throw new AcmeTpmException("Unable to create user properties file at: " + homePath + ": " + e.getMessage());
            }
        }
        
        return homePath;
    }
}
