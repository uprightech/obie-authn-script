package io.jans.agama.obie.util;

import java.io.PrintWriter;
import java.io.StringWriter;

public class JwtVerificationResult {
    
    private final boolean success;
    private final String errormsg;

    private JwtVerificationResult(boolean success) {

        this.success = success;
        errormsg = null;
    }

    private JwtVerificationResult(String errormsg) {

        success = false;
        this.errormsg = errormsg;
    }

    public boolean isVerified() {

        return success;
    }

    public String getErrorMsg() {

        return errormsg;
    }

    public static JwtVerificationResult verificationSuccess() {
        
        return new JwtVerificationResult(true);
    }
    public static JwtVerificationResult exceptionOccured(Throwable cause) {

        StringWriter sw = new StringWriter();
        PrintWriter  pw = new PrintWriter(sw);
        cause.printStackTrace(pw);
        String errormsg = pw.toString();
        pw.close();
        return new JwtVerificationResult(errormsg);
    }

    public static JwtVerificationResult genericVerificationError(String message) {

        return new JwtVerificationResult(message);
    }
}
