import Java from "frida-java-bridge";

Java.perform(function() {
    console.log("[*] Java bridge loaded natively! Waiting for doiv.f (UpdateDevice)...");

    const DoivClass = Java.use("doiv");
    const UpdateDeviceRequestProto = Java.use("hjze");
    const HqycClass = Java.use("hqyc"); 
    const HqxhClass = Java.use("hqxh");
    
    DoivClass.f.overload('bdvk', 'hjze', 'long').implementation = function(bdvkVar, hjzeVar, j) {
        console.log("\n=============================================");
        console.log("[*] Intercepted doiv.f (UpdateDeviceRequest)");

        let deviceObj = hjzeVar.c; 
        if (deviceObj) {
            console.log("[*] Original Device Name (field 'b'): " + deviceObj.b);
        }

        // 1. Serialize using the r() method from the hqvr base class
        let originalByteArray = hjzeVar.r();
        
        let jsArray = new Uint8Array(originalByteArray.length);
        for (let i = 0; i < originalByteArray.length; i++) {
            jsArray[i] = originalByteArray[i];
        }

        let messageId = "msg_" + Math.random().toString(36).substr(2, 9);
        send({ 
            action: 'process_update_device', 
            id: messageId 
        }, jsArray.buffer);

        console.log("[*] Sent to Python. Blocking thread and waiting for response...");

        let modifiedBuffer = null;
        let op = recv('response', function(message, data) {
            if (message.id === messageId) {
                modifiedBuffer = data;
            }
        });
        op.wait(); 

        let modifiedJavaObj = hjzeVar; 
        
        if (modifiedBuffer && modifiedBuffer.byteLength > 0) {
            let modifiedUint8Array = new Uint8Array(modifiedBuffer);
            let newJavaByteArray = Java.array('byte', Array.from(modifiedUint8Array));
            
            try {
                // 2. Deserialize using hqyc.y()
                // Get the default instance of UpdateDeviceRequestProto
                let defaultInstance = UpdateDeviceRequestProto._a ? UpdateDeviceRequestProto._a.value : UpdateDeviceRequestProto.a.value;
                let baseDefaultInstance = Java.cast(defaultInstance, HqycClass);
                let rawExtensionRegistry = HqxhClass._a.value;
                let extensionRegistry = Java.cast(rawExtensionRegistry, HqxhClass);
                console.log("[*] Attempting to parse modified bytes into hqyc object...");
                // Call y(defaultInstance, byteArray, offset, length, extensionRegistry)
                let parsedHqyc = HqycClass.y(
                    baseDefaultInstance, 
                    newJavaByteArray, 
                    0, 
                    newJavaByteArray.length, 
                    extensionRegistry // No more null!
                );
                console.log("[+] Successfully parsed modified bytes into hqyc object!");
                // Cast the returned base hqyc object back to hjze
                modifiedJavaObj = Java.cast(parsedHqyc, UpdateDeviceRequestProto);

            } catch (e) {
                console.log("[-] Error parsing modified bytes: " + e);
            }
            console.log("=============================================\n");
            return this.f(bdvkVar, modifiedJavaObj, j);
        }
        return this.f(bdvkVar, hjzeVar, j);

        
    };
});