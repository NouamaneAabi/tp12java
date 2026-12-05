package com.acme.cxf;

import com.acme.cxf.api.HelloService;
import com.acme.cxf.impl.HelloServiceImpl;
import com.acme.cxf.model.Person;
import com.acme.cxf.security.UTPasswordCallback;
import jakarta.xml.ws.Service;
import jakarta.xml.ws.soap.SOAPFaultException;
import org.apache.cxf.endpoint.Client;
import org.apache.cxf.endpoint.Server;
import org.apache.cxf.frontend.ClientProxy;
import org.apache.cxf.jaxws.JaxWsServerFactoryBean;
import org.apache.cxf.ws.security.wss4j.WSS4JInInterceptor;
import org.apache.cxf.ws.security.wss4j.WSS4JOutInterceptor;
import org.apache.wss4j.common.ext.WSPasswordCallback;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.xml.namespace.QName;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class HelloServiceTest {

    private static int port;
    private static Server unsecureServer;
    private static Server secureServer;
    private static String unsecureAddress;
    private static String secureAddress;

    @BeforeAll
    static void startServers() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        unsecureAddress = "http://localhost:" + port + "/services/hello";
        secureAddress = "http://localhost:" + port + "/services/hello-secure";

        JaxWsServerFactoryBean factory = new JaxWsServerFactoryBean();
        factory.setServiceClass(HelloServiceImpl.class);
        factory.setAddress(unsecureAddress);
        unsecureServer = factory.create();

        Map<String, Object> inProps = new HashMap<>();
        inProps.put("action", "UsernameToken");
        inProps.put("passwordType", "PasswordText");
        inProps.put("passwordCallbackRef", new UTPasswordCallback(Map.of("student", "secret123")));

        JaxWsServerFactoryBean secureFactory = new JaxWsServerFactoryBean();
        secureFactory.setServiceClass(HelloServiceImpl.class);
        secureFactory.setAddress(secureAddress);
        secureServer = secureFactory.create();
        secureServer.getEndpoint().getInInterceptors().add(new WSS4JInInterceptor(inProps));
    }

    @AfterAll
    static void stopServers() {
        if (unsecureServer != null) {
            unsecureServer.destroy();
        }
        if (secureServer != null) {
            secureServer.destroy();
        }
    }

    @Test
    void wsdlIsAccessibleAndDescribesOperations() throws Exception {
        HttpURLConnection conn = (HttpURLConnection) URI.create(unsecureAddress + "?wsdl").toURL().openConnection();
        conn.setRequestMethod("GET");
        assertEquals(200, conn.getResponseCode());
        String wsdlContent = new String(conn.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(wsdlContent.contains("SayHello"));
        assertTrue(wsdlContent.contains("FindPerson"));
        assertTrue(wsdlContent.contains("person") || wsdlContent.contains("Person"));
    }

    @Test
    void unsecureEndpointReturnsGreetingAndPerson() throws Exception {
        URL wsdl = URI.create(unsecureAddress + "?wsdl").toURL();
        QName qname = new QName("http://api.cxf.acme.com/", "HelloService");
        Service svc = Service.create(wsdl, qname);
        HelloService portProxy = svc.getPort(HelloService.class);

        assertEquals("Bonjour, ClientJava", portProxy.sayHello("ClientJava"));
        assertEquals("Bonjour, inconnu", portProxy.sayHello(null));

        Person p = portProxy.findPersonById("P-777");
        assertNotNull(p);
        assertEquals("P-777", p.getId());
        assertEquals("Ada Lovelace", p.getName());
        assertEquals(36, p.getAge());
    }

    @Test
    void secureEndpointRejectsRequestsWithoutToken() throws Exception {
        URL wsdl = URI.create(secureAddress + "?wsdl").toURL();
        QName qname = new QName("http://api.cxf.acme.com/", "HelloService");
        Service svc = Service.create(wsdl, qname);
        HelloService portProxy = svc.getPort(HelloService.class);

        assertThrows(SOAPFaultException.class, () -> portProxy.sayHello("Karim"));
    }

    @Test
    void secureEndpointAcceptsValidUsernameToken() throws Exception {
        URL wsdl = URI.create(secureAddress + "?wsdl").toURL();
        QName qname = new QName("http://api.cxf.acme.com/", "HelloService");
        Service svc = Service.create(wsdl, qname);
        HelloService portProxy = svc.getPort(HelloService.class);

        Map<String, Object> outProps = new HashMap<>();
        outProps.put("action", "UsernameToken");
        outProps.put("user", "student");
        outProps.put("passwordType", "PasswordText");
        outProps.put("passwordCallbackRef", (CallbackHandler) callbacks -> {
            for (Callback cb : callbacks) {
                if (cb instanceof WSPasswordCallback pc) {
                    pc.setPassword("secret123");
                }
            }
        });

        Client client = ClientProxy.getClient(portProxy);
        client.getOutInterceptors().add(new WSS4JOutInterceptor(outProps));

        assertEquals("Bonjour, Karim", portProxy.sayHello("Karim"));
        Person p = portProxy.findPersonById("P-001");
        assertEquals("Ada Lovelace", p.getName());
    }
}
