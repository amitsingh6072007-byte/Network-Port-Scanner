package com.cybersecurity.portscanner;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class PortScannerApplication {

    public static void main(String[] args) {
        SpringApplication.run(
            PortScannerApplication.class, args
        );

        System.out.println(
            "Network Port Scanner Started!"
        );
    }
}
