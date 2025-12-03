package com.example.spring.common;

import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import javax.xml.crypto.AlgorithmMethod;
import javax.xml.crypto.KeySelector;
import javax.xml.crypto.KeySelectorException;
import javax.xml.crypto.KeySelectorResult;
import javax.xml.crypto.XMLCryptoContext;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathFactory;

import com.example.spring.xades.NoUriDereferencer; // Pastikan import class ini ada

public class XMLSignatureVerifier {

    private static PublicKey staticPublicKey = null;

    public static void setVerificationPublicKey(PublicKey key) {
        staticPublicKey = key;
    }

    static {
        System.setProperty("org.jcp.xml.dsig.secureValidation", "false");
    }

    public static SignatureInfo verify(String xmlContent, boolean debugLog) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        Document doc = dbf.newDocumentBuilder().parse(new ByteArrayInputStream(xmlContent.getBytes()));
        return verifyDocument(doc, debugLog);
    }

    private static SignatureInfo verifyDocument(Document doc, boolean debugLog) throws Exception {
        // 1. Cari Node Signature
        XPathFactory xpf = XPathFactory.newInstance();
        XPath xpath = xpf.newXPath();
        NodeList nodes = (NodeList) xpath.evaluate("//*[local-name()='Signature']", doc, XPathConstants.NODESET);

        if (nodes.getLength() == 0) {
            throw new Exception("Signature is missing");
        }
        Node signatureNode = nodes.item(0);

        // 2. Buat Context Validasi
        DOMValidateContext valContext = new DOMValidateContext(new CustomKeySelector(), signatureNode);
        valContext.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.FALSE);

        // =========================================================================
        // PERBAIKAN 1: REGISTER ID (Mengatasi error "Cannot resolve element with ID")
        // =========================================================================
        registerIds(doc, valContext);

        // =========================================================================
        // PERBAIKAN 2: SET CUSTOM DEREFERENCER (Mengatasi "CoreValidity: false")
        // Ini diambil dari kode contoh Anda agar logic-nya cocok dengan Signer.
        // =========================================================================
        NodeList docNodes = doc.getElementsByTagName("Document");
        if (docNodes.getLength() > 0) {
            Element docNode = (Element) docNodes.item(0);

            // Siapkan stream hanya dari elemen <Document>
            ByteArrayOutputStream refOutputStream = new ByteArrayOutputStream();
            Transformer xform = TransformerFactory.newInstance().newTransformer();
            xform.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
            xform.transform(new DOMSource(docNode), new StreamResult(refOutputStream));

            // Pasang dereferencer khusus
            // Pastikan NoUriDereferencer.java bisa diakses oleh class ini
            valContext.setURIDereferencer(
                    new NoUriDereferencer(
                            new ByteArrayInputStream(refOutputStream.toByteArray()
                            )
                    )
            );
        }

        // 3. Unmarshal & Validate
        XMLSignatureFactory fac = XMLSignatureFactory.getInstance("DOM");
        XMLSignature signature = fac.unmarshalXMLSignature(valContext);
        boolean coreValidity = signature.validate(valContext);

        // --- Debugging Logic ---
        SignatureInfo result = new SignatureInfo();
        result.setCoreValid(coreValidity);
        result.setSignature(signature);

        if (debugLog) {
            System.out.println("Signature Core Validity: " + coreValidity);
            if (!coreValidity) {
                boolean sv = signature.getSignatureValue().validate(valContext);
                System.out.println("Signature Value Validity: " + sv);
                for (Object refObj : signature.getSignedInfo().getReferences()) {
                    Reference ref = (Reference) refObj;
                    boolean refValid = ref.validate(valContext);
                    System.out.println("Ref URI [" + ref.getURI() + "] Valid? " + refValid);
                }
            }
        }
        return result;
    }

    // Helper untuk mendaftarkan ID (Sama seperti sebelumnya)
    private static void registerIds(Document doc, DOMValidateContext valContext) {
        // SignedProperties
        NodeList signedProps = doc.getElementsByTagNameNS("http://uri.etsi.org/01903/v1.3.2#", "SignedProperties");
        if (signedProps.getLength() > 0) {
            valContext.setIdAttributeNS((Element) signedProps.item(0), null, "Id");
        }

        // KeyInfo
        NodeList keyInfos = doc.getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "KeyInfo");
        if (keyInfos.getLength() > 0) {
            valContext.setIdAttributeNS((Element) keyInfos.item(0), null, "Id");
        }
    }

    private static class CustomKeySelector extends KeySelector {

        @Override
        public KeySelectorResult select(KeyInfo keyInfo, Purpose purpose, AlgorithmMethod method, XMLCryptoContext context) throws KeySelectorException {
            if (staticPublicKey == null) {
                throw new KeySelectorException("Public key not set");
            }
            return () -> staticPublicKey;
        }
    }

    // Class SignatureInfo & ReferenceInfo (Biarkan seperti yang Anda punya)
    public static class SignatureInfo {

        private boolean coreValid;
        private XMLSignature signature;

        public boolean isCoreValid() {
            return coreValid;
        }

        public void setCoreValid(boolean coreValid) {
            this.coreValid = coreValid;
        }

        public void setSignature(XMLSignature signature) {
            this.signature = signature;
        }
    }
}
