
package com.cybersecurity.portscanner;

import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController
@RequestMapping("/api")
public class PortScannerController {

    private final ScannerService scannerService;

    public PortScannerController(
        ScannerService scannerService
    ) {
        this.scannerService = scannerService;
    }

    public record ScanRequest(
        String host,
        int startPort,
        int endPort
    ) {}

    @PostMapping("/scan")
    public List<ScannerService.PortResult> scan(
        @RequestBody ScanRequest request
    ) throws Exception {

        if (request.host() == null ||
            request.host().isBlank() ||
            request.host().length() > 253) {

            throw new IllegalArgumentException(
                "Enter a valid target host."
            );
        }

        if (request.startPort() < 1 ||
            request.endPort() > 65535 ||
            request.startPort() > request.endPort() ||
            request.endPort() - request.startPort() > 63) {

            throw new IllegalArgumentException(
                "Maximum 64 ports can be scanned at once."
            );
        }

        return scannerService.scan(
            request.host(),
            request.startPort(),
            request.endPort()
        );
    }
}
