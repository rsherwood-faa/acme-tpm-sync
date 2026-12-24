package gov.dot.faa.ang.idms.acmetpm.webserver.configs;

import java.util.List;

public record IISConfigRecord(    
    String siteName,
    List<Binding> bindings
) implements ConfigRecord {
    public record Binding(
            String protocol,
            String certificateStoreName,
            List<Application> applications
        ) {
        public record Application(
                String path,
                List<VirtualDirectory> virtualDirectories
            ) {
            public record VirtualDirectory(
                    String path,
                    String physicalPath) {
            }
        }
    }

    @Override
    public boolean sslEnabled() {
        return this.bindings()
                .stream()
                .anyMatch(
                    binding -> binding.protocol.equals("https")
                );
    }
}

