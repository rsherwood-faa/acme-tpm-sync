package gov.dot.faa.ang.idms.acmetpm.crypto.keystore;

import module java.base;
import java.util.prefs.Preferences;


import org.slf4j.*;

import gov.dot.faa.ang.idms.acmetpm.PlatformHelper;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.CryptoProperties;
import gov.dot.faa.ang.idms.acmetpm.configuration.ApplicationProperties.KeyStoreProperties.CapiKeyStoreProperties;
import gov.dot.faa.ang.idms.acmetpm.crypto.TpmProvider.KeyInformation;
import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;

import static java.lang.foreign.ValueLayout.*;

public final class CapiTpmKeyStore implements TpmKeyStore {
    private static final Logger logger = LoggerFactory.getLogger(CapiTpmKeyStore.class);
    private static final Integer ERROR_BUFFER_SIZE = 1024;
    private final KeyStore tpmKeystore;
    private static Path tmpDllPath;

    public CapiTpmKeyStore(CapiKeyStoreProperties capi) throws AcmeTpmException {
        try {
            if (isAdministrator()) {
                tpmKeystore = KeyStore.getInstance("Windows-MY-LOCALMACHINE", "SunMSCAPI"); // Machine store
            } else {
                tpmKeystore = KeyStore.getInstance("Windows-MY", "SunMSCAPI"); // User store
            }
        } catch (KeyStoreException | NoSuchProviderException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    @Override
    public void initialize() throws AcmeTpmException {
        if (!System.getProperty("os.name").startsWith("Windows")) {
            throw new AcmeTpmException("CAPI key generation only works on windows.");
        }
        try {
            tmpDllPath = PlatformHelper.loadPlatformLibrary();
        } catch (IOException e) {
            throw new AcmeTpmException(e.getMessage());
        }
    }

    @Override
    public KeyStore getJavaKeyStore() throws AcmeTpmException {
        return tpmKeystore;
    }

    /**
     * Generates a TPM backed key in the Appropriate Keystore
     * 
     * @param subjectDn the desired subject DN for the certificate
     * @throws AcmeTpmException
     */
    @Override 
    public void addAlias(String keyAlias, CryptoProperties cryptoProps) throws AcmeTpmException {
        // TODO: Only supports EC keys right now
        try (var arena = Arena.ofConfined()) {
            var lib = SymbolLookup.libraryLookup(tmpDllPath, arena);
            var generateFunction = Linker.nativeLinker().downcallHandle(
                    lib.findOrThrow("generate_tpm_key"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT));

            MemorySegment aliasSeg = arena.allocateFrom(keyAlias, StandardCharsets.UTF_8);
            // using the key alias as the container ID, since it's not relevant in Java.
            MemorySegment containerSeg = arena.allocateFrom(keyAlias, StandardCharsets.UTF_8); 
            MemorySegment subjectSeg = arena.allocateFrom("CN=keyAlias", StandardCharsets.UTF_8);

            MemorySegment errorBuffer = arena.allocate(ERROR_BUFFER_SIZE);

            int returnCode = (int) generateFunction.invokeExact(aliasSeg, containerSeg, subjectSeg, errorBuffer,
                    ERROR_BUFFER_SIZE.intValue());

            if (returnCode != 0) {
                String errorDetails = errorBuffer.getString(0, StandardCharsets.UTF_8);
                throw new AcmeTpmException("TPM Key Generation failed (code " + returnCode + "): " + errorDetails);
            } else {
                logger.info("Successfully generated TPM key with alias '{}' in container '{}'", keyAlias, keyAlias);
                String errorDetails = errorBuffer.getString(0, StandardCharsets.UTF_8);
                if (!errorDetails.isEmpty()) {
                    logger.warn("TPM Key Generation returned warnings: {}", errorDetails);
                }
            }
        } catch (Throwable e) {
            throw new AcmeTpmException("Failed to generate TPM key: " + e.getMessage());
        } finally {
            try {
                Files.deleteIfExists(tmpDllPath);
            } catch (IOException e) {
                logger.warn(
                        "Unable to immediately delete temporary native library {}; deletion is deferred to JVM exit",
                        tmpDllPath);
            }
        }
    }

    /**
     * @return boolean if the current program is running with administrator
     *         privileges on windows.
     */
    private boolean isAdministrator() {
        try {
            Preferences prefs = Preferences.systemRoot();
            prefs.put("foo", "bar"); // throws SecurityException if not admin
            prefs.remove("foo");
            prefs.flush();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public KeyInformation getKeyInformation(String alias) throws AcmeTpmException {
        throw new AcmeTpmException("Unimplemented method 'getKeyInformation'");
    }

}
