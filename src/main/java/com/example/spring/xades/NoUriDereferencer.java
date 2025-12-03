package com.example.spring.xades;

import javax.xml.crypto.*;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

public class NoUriDereferencer implements URIDereferencer {

    private final byte[] dataBytes;
    private final Element signedPropsElement;
    private final String signedPropsId;

    // =========================================================================
    // CONSTRUCTOR 1: Untuk Verifier (Hanya butuh InputStream)
    // =========================================================================
    // Constructor ini dipanggil oleh XMLSignatureVerifier.java
    public NoUriDereferencer(InputStream inputStream) throws IOException {
        // Panggil constructor utama dengan parameter null untuk elemen & ID
        // karena Verifier tidak membutuhkannya (sudah dihandle oleh registerIds)
        this(inputStream, null, null);
    }

    // =========================================================================
    // CONSTRUCTOR 2: Untuk Signer (Butuh InputStream + Element Injection)
    // =========================================================================
    // Constructor ini dipanggil oleh XadesBesSigner.java
    public NoUriDereferencer(InputStream inputStream, Element signedPropsElement, String signedPropsId) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int nRead;
        byte[] data = new byte[1024];
        while ((nRead = inputStream.read(data, 0, data.length)) != -1) {
            buffer.write(data, 0, nRead);
        }
        buffer.flush();
        this.dataBytes = buffer.toByteArray();

        this.signedPropsElement = signedPropsElement;
        this.signedPropsId = signedPropsId;
    }

    @Override
    public Data dereference(URIReference uriRef, XMLCryptoContext ctx) throws URIReferenceException {
        String uri = uriRef.getURI();

        // KASUS 1: URI Null (Document Utama)
        // Dipakai oleh Signer & Verifier untuk mengarah ke konten <Document>
        if (uri == null) {
            return new OctetStreamData(new ByteArrayInputStream(this.dataBytes));
        }

        // KASUS 2: URI mengarah ke SignedProperties
        // Kita tambah pengecekan "signedPropsId != null" agar aman saat dipakai Verifier
        if (signedPropsId != null && uri.equals("#" + signedPropsId)) {
            return new NodeSetData() {
                public java.util.Iterator iterator() {
                    return Collections.singletonList((Node) signedPropsElement).iterator();
                }
            };
        }

        // KASUS 3: URI Lainnya (misal KeyInfo) -> Serahkan ke default Java
        // Di Verifier, fungsi registerIds() yang Anda tambahkan sebelumnya akan menangani ini
        return XMLSignatureFactory.getInstance("DOM").getURIDereferencer().dereference(uriRef, ctx);
    }
}
