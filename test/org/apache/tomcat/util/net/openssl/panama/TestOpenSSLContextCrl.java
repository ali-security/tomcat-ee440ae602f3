/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.openssl.panama;

import java.io.File;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.TesterSupport;

/*
 * If the OpenSSL FFM (Panama) implementation fails to load the configured certificate revocation list(s), the TLS
 * configuration must fail rather than continuing without the CRL(s), as the JSSE and OpenSSL (JNI) implementations do.
 * Otherwise revoked client certificates would be accepted.
 *
 * The FFM classes are only referenced by name as they require a more recent Java version than the one used to compile
 * the tests.
 */
public class TestOpenSSLContextCrl extends TomcatBaseTest {

    private static final String FFM_IMPLEMENTATION = "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";
    private static final String FFM_CONTEXT = "org.apache.tomcat.util.net.openssl.panama.OpenSSLContext";


    @Test
    public void testInvalidCrlFile() throws Exception {
        // An existing PEM file that contains neither a CRL nor a certificate
        configure(new File(TesterSupport.LOCALHOST_RSA_KEY_PEM).getAbsolutePath(), null);
        assertStartFailsWithCrlError();
    }


    @Test
    public void testInvalidCrlPath() throws Exception {
        // OpenSSL rejects an empty directory name
        configure(null, "");
        assertStartFailsWithCrlError();
    }


    @Test
    public void testValidCrlFile() throws Exception {
        configure(new File(TesterSupport.EMPTY_CRL).getAbsolutePath(), null);
        // A CRL that can be loaded must not prevent the connector from starting
        getTomcatInstance().start();
    }


    @Test
    public void testValidCrlPath() throws Exception {
        configure(null, new File(TesterSupport.SSL_DIR).getAbsolutePath());
        // A CRL directory that can be used must not prevent the connector from starting
        getTomcatInstance().start();
    }


    private void configure(String crlFile, String crlPath) {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        // The FFM implementation configures the CRL(s) when the server certificate is provided as PEM files
        certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_RSA_CERT_PEM).getAbsolutePath());
        certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_RSA_KEY_PEM).getAbsolutePath());

        if (crlFile != null) {
            sslHostConfig.setCertificateRevocationListFile(crlFile);
        }
        if (crlPath != null) {
            sslHostConfig.setCertificateRevocationListPath(crlPath);
        }

        // Skips the test if FFM is not available (or with the APR connector)
        TesterSupport.configureSSLImplementation(tomcat, FFM_IMPLEMENTATION, true);
    }


    private void assertStartFailsWithCrlError() throws Exception {
        try {
            getTomcatInstance().start();
            Assert.fail("The connector started with a certificate revocation list that could not be loaded");
        } catch (LifecycleException e) {
            // The failure must be the CRL error raised by the FFM OpenSSLContext
            Throwable t = e;
            while (t != null) {
                if (t instanceof IllegalArgumentException && t.getStackTrace().length > 0 &&
                        FFM_CONTEXT.equals(t.getStackTrace()[0].getClassName())) {
                    return;
                }
                t = t.getCause();
            }
            throw new AssertionError("The start failed but not because the CRL could not be loaded", e);
        }
    }
}
