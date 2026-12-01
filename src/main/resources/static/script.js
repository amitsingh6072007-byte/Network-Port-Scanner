
async function startScan() {

    const host = document.getElementById("host").value.trim();

    const startPort = Number(
        document.getElementById("startPort").value
    );

    const endPort = Number(
        document.getElementById("endPort").value
    );

    const button = document.getElementById("scanBtn");
    const message = document.getElementById("message");
    const resultBody = document.getElementById("resultBody");

    if (!host || !startPort || !endPort ||
        startPort < 1 || endPort > 65535 ||
        startPort > endPort ||
        endPort - startPort > 63) {

        message.textContent = "Please enter valid scan details.";
        return;
    }

    button.disabled = true;
    button.textContent = "SCANNING...";
    message.textContent = "Scanning authorized target...";

    resultBody.replaceChildren();

    document.getElementById("total").textContent = "0";
    document.getElementById("open").textContent = "0";
    document.getElementById("closed").textContent = "0";

    try {

        const response = await fetch("/api/scan", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                host: host,
                startPort: startPort,
                endPort: endPort
            })

        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.message || "Scan failed");
        }

        let openCount = 0;

        data.forEach(item => {

            if (item.status === "OPEN") {
                openCount++;
            }

            const row = document.createElement("tr");

            const port = document.createElement("td");
            port.textContent = item.port;

            const service = document.createElement("td");
            service.textContent = item.service;

            const status = document.createElement("td");
            status.textContent = item.status;

            status.className =
                item.status === "OPEN"
                ? "open-status"
                : "closed-status";

            row.append(port, service, status);

            resultBody.appendChild(row);

        });

        document.getElementById("total").textContent = data.length;

        document.getElementById("open").textContent = openCount;

        document.getElementById("closed").textContent =
            data.length - openCount;

        message.textContent = "Scan completed successfully!";

    } catch (error) {

        message.textContent = "Error: " + error.message;

    } finally {

        button.disabled = false;
        button.textContent = "START SCAN →";

    }
}
