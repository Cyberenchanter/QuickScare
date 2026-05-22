import Java from "frida-java-bridge";

Java.perform(function () {
    console.log("[*] Hooking doiv.c (ListPublicCertificates)...");

    const DoivClass = Java.use("doiv");
    const ListPublicCertificatesResponseProto = Java.use("hjxd");

    DoivClass.c.overload('bdvk', 'hjxc', 'long').implementation = function (bdvkVar, hjxcVar, j) {
        const response = this.c(bdvkVar, hjxcVar, j);

        if (response === null) {
            console.log("[-] Response is null, skipping.");
            return response;
        }

        try {
            const typedResponse = Java.cast(response, ListPublicCertificatesResponseProto);

            // Serialize to byte[] via inherited MessageLite.r()
            const byteArray = typedResponse.r();
            console.log("[*] Serialized " + byteArray.length + " bytes, sending to host...");

            // Convert signed Java bytes -> unsigned JS Uint8Array
            const jsBytes = new Uint8Array(byteArray.length);
            for (let i = 0; i < byteArray.length; i++) {
                jsBytes[i] = byteArray[i] & 0xFF;
            }

            // send() with ArrayBuffer ships raw binary to Python out-of-band,
            // no console, no size limit concerns
            send({ action: "dump_certs" }, jsBytes.buffer);
            console.log("[+] Binary payload sent to host.");

        } catch (err) {
            console.log("[-] Error: " + err);
            console.log(err.stack);
        }

        return response;
    };
});