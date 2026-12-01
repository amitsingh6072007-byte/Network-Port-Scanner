
package com.cybersecurity.portscanner;

import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Value;

import java.net.*;
import java.util.*;
import java.io.IOException;

@Service
public class ScannerService {

    @Value("${scanner.allowed-hosts:}")
    private String allowedHosts;

    public record PortResult(
        int port,
        String service,
        String status
    ) {}

    public List<PortResult> scan(
        String host, int startPort, int endPort
    ) throws Exception {

        host = host.trim().toLowerCase(Locale.ROOT);

        // Check authorized host
        Set<String> allowed = new HashSet<>();

        for (String item : allowedHosts.split(",")) {
            if (!item.isBlank()) {
                allowed.add(item.trim().toLowerCase(Locale.ROOT));
            }
        }

        if (!allowed.contains(host)) {
            throw new IllegalArgumentException(
                "Target is not in the authorized host list."
            );
        }

        // Resolve target only once
        InetAddress[] addresses =
            InetAddress.getAllByName(host);

        if (addresses.length == 0) {
            throw new IllegalArgumentException(
                "Host could not be resolved."
            );
        }

        List<InetAddress> safeAddresses =
            new ArrayList<>();

        for (InetAddress address : addresses) {
            if (!(address instanceof Inet4Address)
                || !isPublicIPv4(address)) {

                throw new IllegalArgumentException(
                    "Target must resolve only to public IPv4 addresses."
                );
            }

            safeAddresses.add(address);
        }

        List<PortResult> results = new ArrayList<>();

        for (int port = startPort; port <= endPort; port++) {

            boolean open = false;

            for (InetAddress address : safeAddresses) {

                try (Socket socket = new Socket()) {

                    socket.connect(
                        new InetSocketAddress(address, port),
                        400
                    );

                    open = true;
                    break;

                } catch (IOException e) {
                    // Connection failed or timed out
                }
            }

            results.add(new PortResult(
                port,
                getServiceName(port),
                open ? "OPEN" : "CLOSED"
            ));
        }

        return results;
    }

    private boolean isPublicIPv4(InetAddress address) {

        byte[] b = address.getAddress();

        int a = b[0] & 255;
        int c = b[1] & 255;
        int d = b[2] & 255;

        if (address.isAnyLocalAddress()
            || address.isLoopbackAddress()
            || address.isLinkLocalAddress()
            || address.isSiteLocalAddress()
            || address.isMulticastAddress()) {
            return false;
        }

        // Reject special/reserved IPv4 ranges
        if (a == 0 || a == 10 || a == 127 || a >= 224)
            return false;

        if (a == 100 && c >= 64 && c <= 127)
            return false;

        if (a == 169 && c == 254)
            return false;

        if (a == 172 && c >= 16 && c <= 31)
            return false;

        if (a == 192 && c == 168)
            return false;

        if (a == 192 && c == 0)
            return false;

        if (a == 192 && c == 2)
            return false;

        if (a == 198 && (c == 18 || c == 19))
            return false;

        if (a == 198 && c == 51 && d == 100)
            return false;

        if (a == 203 && c == 0 && d == 113)
            return false;

        return true;
    }

    private String getServiceName(int port) {

        return switch (port) {
            case 21 -> "FTP";
            case 22 -> "SSH";
            case 23 -> "Telnet";
            case 25 -> "SMTP";
            case 53 -> "DNS";
            case 80 -> "HTTP";
            case 110 -> "POP3";
            case 143 -> "IMAP";
            case 443 -> "HTTPS";
            case 3306 -> "MySQL";
            case 5432 -> "PostgreSQL";
            case 8080 -> "HTTP Alternate";
            default -> "Unknown";
        };
    }
}
