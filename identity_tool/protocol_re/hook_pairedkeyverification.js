
/*
Usage:
setprop arm64.memtag.process.com.google.android.gms.persistent off
am force-stop com.google.android.gms
frida -U -n com.google.android.gms.persistent -l hook_pairedkeyverification.js
*/

Java.perform(function () {
  var PairedKeyAuthResult = Java.use("dnbi");
  var MetadataCryptoHelper = Java.use("dnbg");
  var NearbySharingCertificateManager = Java.use("dmtv");
  function bytesToHex(byteArray) {
        if (!byteArray) return "null";
        var jsArray = Java.array('byte', byteArray);
        var hexStr = "";
        for (var i = 0; i < jsArray.length; i++) {
            var hex = (jsArray[i] & 0xFF).toString(16).toUpperCase().padStart(2, '0');
            hexStr += hex;
        }
        return hexStr;
    }

  var sigCheckCount = 0;
  var sigCheckPassed = false;

  // 1. Hook the Signature Verification (Gatekeeper 2)
  MetadataCryptoHelper.c.overload('java.util.List', 'java.util.List', 'dmzn').implementation = function (token, signature, credential) {
    sigCheckCount++;
    console.log("\n[*] MetadataCryptoHelper.c() [Signature Check #" + sigCheckCount + "] Executing...");
    var result = this.c(token, signature, credential);
    console.log("    -> Verification Result: " + result);

    if (result) {
        sigCheckPassed = true;
    }
    return result;
  };

  // 2. Hook the Final Verification Result Wrapper
  PairedKeyAuthResult.$init.implementation = function (verifyResult, qrCodeMatched) {
    var resultStr = verifyResult.toString();
    console.log("\n==================================================");
    console.log("=== PairedKeyAuthResult Created ===");
    console.log("  Raw Result String : " + resultStr);
    console.log("  QR Code Matched   : " + qrCodeMatched);

    var isSuccess = resultStr.indexOf("Success") !== -1 || resultStr.indexOf("Successful") !== -1;
    var isFailed = resultStr.indexOf("Failed") !== -1 || resultStr.indexOf("dmyv") !== -1;
    var isUnable = resultStr.indexOf("Unable") !== -1 || resultStr.indexOf("dmyx") !== -1;

    if (isSuccess) {
      console.log("  >> OVERALL STATUS : SUCCESS");
    } else if (isFailed) {
      console.log("  >> OVERALL STATUS : FAILED");
    } else if (isUnable) {
      console.log("  >> OVERALL STATUS : UNABLE");
    } else {
      console.log("  >> OVERALL STATUS : UNKNOWN");
    }

    console.log("  >> SIGNATURE CHECK: " + (sigCheckPassed ? "PASSED" : "FAILED") + " (Attempted " + sigCheckCount + " times)");

    // 3. Deduce the Auth Token Hash Status
    var hashVerified = "UNKNOWN";
    
    if (isSuccess) {
        hashVerified = "PASSED"; 
    } else if (isFailed && !sigCheckPassed) {
        hashVerified = "PASSED"; // The hash passed, but the bad signature dragged the overall result down to FAILED
    } else if (isUnable && sigCheckPassed) {
        hashVerified = "FAILED"; // Signature passed, but bad hash dragged it to UNABLE
    } else if (!isSuccess && !sigCheckPassed) {
        hashVerified = "FAILED"; // Both failed
    }

    console.log("  >> AUTH HASH CHECK: " + hashVerified);
    console.log("==================================================\n");

    // Reset the state trackers for the next file transfer
    sigCheckCount = 0;
    sigCheckPassed = false;

    return this.$init(verifyResult, qrCodeMatched);
  };
  NearbySharingCertificateManager.B.overload('[B', '[B', '[B').implementation = function (publicKey, data, intendedSignature) {
        console.log("\n    [!] NearbySharingCertificateManager.B() [ECDSA Verifier Intercepted]");
        
        var pubKeyHex = bytesToHex(publicKey);
        var dataHex = bytesToHex(data);
        var sigHex = bytesToHex(intendedSignature);

        console.log("        -> Public Key : " + pubKeyHex);
        console.log("        -> Payload    : " + dataHex);
        
        if (dataHex !== "null" && dataHex.length >= 2) {
            var prefix = dataHex.substring(0, 2);
            var prefixName = (prefix === "01") ? "SENDER (0x01)" : (prefix === "02") ? "RECEIVER (0x02)" : "UNKNOWN";
            console.log("           [Prefix: " + prefix + " -> " + prefixName + "]");
        }

        console.log("        -> Signature  : " + sigHex);

        var result = this.B(publicKey, data, intendedSignature);
        console.log("        -> ECDSA Match: " + result);

        return result;
    };
});