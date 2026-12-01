package Client;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Double Ratchet simplificado para la practica:
 * - RootKey inicial compartida (128 bits), sin X3DH.
 * - X25519 + HKDF para el ratchet Diffie-Hellman.
 * - HMAC-SHA256 para las cadenas de envio y recepcion.
 * - AES-128-GCM para cada mensaje.
 * - Cabeceras sin cifrar, pero autenticadas mediante GCM.
 * - Solo mensajes recibidos en orden; no se guardan claves de mensajes omitidos.
 *
 * Esta clase no utiliza MQTT: solo cifra y descifra paquetes de bytes.
 */
public class DoubleRatchet {

    // La practica autoriza establecer esta RootKey de 16 bytes en el codigo.
    // SOLO para el laboratorio: en un chat real no se publicaria una clave fija.
    private static final byte[] ROOT_INICIAL =
            HexFormat.of().parseHex("00112233445566778899aabbccddeeff");

    private static final byte[] INFO_HKDF =
            "Jchat-DoubleRatchet-Root-v1".getBytes(StandardCharsets.UTF_8);
    private static final int NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int MAX_PUBLIC_KEY_BYTES = 256;
    private static final int MAX_CIPHERTEXT_BYTES = 1024 * 1024;
    private static final SecureRandom ALEATORIO = new SecureRandom();

    private KeyPair dhPropio;          // Par publico/privado Diffie-Hellman actual
    private PublicKey dhRemoto;        // Clave publica Diffie-Hellman del otro
    private byte[] rootKey;            // RK: clave raiz actual
    private byte[] claveEnvio;         // CKs: cadena para enviar
    private byte[] claveRecepcion;     // CKr: cadena para recibir
    private int enviados;              // Ns: mensajes enviados en la cadena
    private int recibidos;             // Nr: mensajes recibidos en la cadena
    private int longitudAnterior;      // PN: longitud de la cadena anterior

    private DoubleRatchet() {
        rootKey = ROOT_INICIAL.clone();
    }

    /** Bob crea su par DH. Su cadena inicial le permite enviar primero. */
    public static DoubleRatchet iniciarBob() throws GeneralSecurityException {
        DoubleRatchet estado = new DoubleRatchet();
        estado.dhPropio = crearParDH();
        estado.claveEnvio = cadenaInicialBob();
        return estado;
    }

    /** Alicia necesita la clave publica inicial de Bob; puede enviar o recibir primero. */
    public static DoubleRatchet iniciarAlice(byte[] clavePublicaBob)
            throws GeneralSecurityException {
        DoubleRatchet estado = new DoubleRatchet();
        estado.dhPropio = crearParDH();
        estado.dhRemoto = importarPublica(clavePublicaBob);

        byte[] secreto = calcularDH(estado.dhPropio, estado.dhRemoto);
        ResultadoRaiz r = derivarRaiz(estado.rootKey, secreto);
        estado.rootKey = r.raiz;
        estado.claveEnvio = r.cadena;
        estado.claveRecepcion = cadenaInicialBob();
        return estado;
    }

    /** Se usa para transmitir la clave publica inicial de Bob. No es secreta. */
    public synchronized byte[] getClavePublica() {
        return dhPropio.getPublic().getEncoded();
    }

    /** Devuelve un paquete binario listo para enviar por MQTT. */
    public synchronized byte[] cifrar(String texto)
            throws GeneralSecurityException, IOException {
        if (claveEnvio == null) {
            throw new IllegalStateException("El intercambio inicial de claves aun no ha terminado");
        }

        // HMAC obtiene una clave para este mensaje y la siguiente clave de cadena.
        ResultadoCadena r = derivarCadena(claveEnvio);
        byte[] cabecera = crearCabecera(dhPropio.getPublic(), longitudAnterior, enviados);
        byte[] nonce = new byte[NONCE_BYTES];
        ALEATORIO.nextBytes(nonce);

        byte[] cifrado = aesCifrar(r.mensaje, nonce,
                texto.getBytes(StandardCharsets.UTF_8), cabecera);

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream datos = new DataOutputStream(buffer);
        datos.writeInt(cabecera.length);
        datos.write(cabecera);
        datos.write(nonce);
        datos.writeInt(cifrado.length);
        datos.write(cifrado);
        datos.flush();

        claveEnvio = r.siguiente;
        enviados++;
        return buffer.toByteArray();
    }

    /** Descifra un paquete MQTT y devuelve el mensaje original. */
    public synchronized String descifrar(byte[] paquete)
            throws GeneralSecurityException, IOException {
        DataInputStream datos = new DataInputStream(new ByteArrayInputStream(paquete));
        int longitudCabecera = datos.readInt();
        if (longitudCabecera < 12 || longitudCabecera > MAX_PUBLIC_KEY_BYTES + 12) {
            throw new IOException("Cabecera invalida");
        }
        byte[] cabecera = new byte[longitudCabecera];
        datos.readFully(cabecera);
        Cabecera h = leerCabecera(cabecera);

        byte[] nonce = new byte[NONCE_BYTES];
        datos.readFully(nonce);
        int longitudCifrado = datos.readInt();
        if (longitudCifrado < 16 || longitudCifrado > MAX_CIPHERTEXT_BYTES) {
            throw new IOException("Longitud de mensaje invalida");
        }
        byte[] cifrado = new byte[longitudCifrado];
        datos.readFully(cifrado);
        if (datos.available() != 0) {
            throw new IOException("Datos adicionales no esperados");
        }

        // Trabajamos con valores temporales: si GCM falla, no alteramos el estado.
        KeyPair nuevoDHPropio = dhPropio;
        PublicKey nuevoDHRemoto = dhRemoto;
        byte[] nuevaRaiz = rootKey;
        byte[] nuevaEnvio = claveEnvio;
        byte[] nuevaRecepcion = claveRecepcion;
        int nuevosEnviados = enviados;
        int nuevosRecibidos = recibidos;
        int nuevaLongitudAnterior = longitudAnterior;

        boolean nuevaClaveRemota = nuevoDHRemoto == null ||
                !Arrays.equals(nuevoDHRemoto.getEncoded(), h.publica.getEncoded());

        if (nuevaClaveRemota) {
            // Ratchet DH: primero actualiza la cadena de recepcion.
            nuevaLongitudAnterior = nuevosEnviados;
            nuevosEnviados = 0;
            nuevosRecibidos = 0;
            nuevoDHRemoto = h.publica;

            ResultadoRaiz rRecepcion = derivarRaiz(nuevaRaiz,
                    calcularDH(nuevoDHPropio, nuevoDHRemoto));
            nuevaRaiz = rRecepcion.raiz;
            nuevaRecepcion = rRecepcion.cadena;

            // Despues genera un par DH nuevo y la proxima cadena de envio.
            nuevoDHPropio = crearParDH();
            ResultadoRaiz rEnvio = derivarRaiz(nuevaRaiz,
                    calcularDH(nuevoDHPropio, nuevoDHRemoto));
            nuevaRaiz = rEnvio.raiz;
            nuevaEnvio = rEnvio.cadena;
        }

        if (h.numero != nuevosRecibidos) {
            throw new IOException("Mensajes fuera de orden (la practica no los contempla)");
        }
        if (nuevaRecepcion == null) {
            throw new GeneralSecurityException("Cadena de recepcion sin inicializar");
        }

        ResultadoCadena r = derivarCadena(nuevaRecepcion);
        byte[] texto = aesDescifrar(r.mensaje, nonce, cifrado, cabecera);

        // Solo guardamos las claves nuevas si el mensaje era autentico.
        dhPropio = nuevoDHPropio;
        dhRemoto = nuevoDHRemoto;
        rootKey = nuevaRaiz;
        claveEnvio = nuevaEnvio;
        claveRecepcion = r.siguiente;
        enviados = nuevosEnviados;
        recibidos = nuevosRecibidos + 1;
        longitudAnterior = nuevaLongitudAnterior;
        return new String(texto, StandardCharsets.UTF_8);
    }

    private static KeyPair crearParDH() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("X25519").generateKeyPair();
    }

    private static PublicKey importarPublica(byte[] codificada)
            throws GeneralSecurityException {
        return KeyFactory.getInstance("X25519")
                .generatePublic(new X509EncodedKeySpec(codificada));
    }

    private static byte[] calcularDH(KeyPair propio, PublicKey remoto)
            throws GeneralSecurityException {
        KeyAgreement acuerdo = KeyAgreement.getInstance("X25519");
        acuerdo.init(propio.getPrivate());
        acuerdo.doPhase(remoto, true);
        return acuerdo.generateSecret();
    }

    /**
     * Cadena temporal de Bob -> Alicia, mencionada como opcion en la seccion 3.3
     * de los apuntes. Se deriva de la raiz inicial con una etiqueta distinta.
     * Cuando Bob reciba la primera clave publica DH de Alicia, esta cadena
     * se sustituira por una nueva obtenida con Diffie-Hellman y HKDF.
     */
    private static byte[] cadenaInicialBob() throws GeneralSecurityException {
        return hmac(ROOT_INICIAL,
                "Jchat-Bob-a-Alicia-inicial".getBytes(StandardCharsets.UTF_8));
    }

    /** HKDF-SHA256: de la raiz y el secreto DH obtenemos nueva RK y nueva CK. */
    private static ResultadoRaiz derivarRaiz(byte[] raizActual, byte[] secretoDH)
            throws GeneralSecurityException {
        byte[] prk = hmac(raizActual, secretoDH); // HKDF-Extract
        byte[] salida = hkdfExpand(prk, INFO_HKDF, 48); // HKDF-Expand
        return new ResultadoRaiz(Arrays.copyOfRange(salida, 0, 16),
                Arrays.copyOfRange(salida, 16, 48));
    }

    private static byte[] hkdfExpand(byte[] prk, byte[] info, int longitud)
            throws GeneralSecurityException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        byte[] anterior = new byte[0];
        int contador = 1;
        while (salida.size() < longitud) {
            ByteArrayOutputStream entrada = new ByteArrayOutputStream();
            entrada.writeBytes(anterior);
            entrada.writeBytes(info);
            entrada.write(contador++);
            anterior = hmac(prk, entrada.toByteArray());
            salida.writeBytes(anterior);
        }
        return Arrays.copyOf(salida.toByteArray(), longitud);
    }

    /** HMAC: 0x01 produce la clave AES; 0x02 produce la siguiente clave de cadena. */
    private static ResultadoCadena derivarCadena(byte[] claveCadena)
            throws GeneralSecurityException {
        byte[] mk = Arrays.copyOf(hmac(claveCadena, new byte[] { 0x01 }), 16);
        byte[] ck = hmac(claveCadena, new byte[] { 0x02 });
        return new ResultadoCadena(ck, mk);
    }

    private static byte[] hmac(byte[] clave, byte[] datos)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(clave, "HmacSHA256"));
        return mac.doFinal(datos);
    }

    private static byte[] aesCifrar(byte[] clave, byte[] nonce, byte[] texto,
            byte[] cabecera) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(clave, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce));
        cipher.updateAAD(cabecera); // Protege la cabecera sin ocultarla.
        return cipher.doFinal(texto);
    }

    private static byte[] aesDescifrar(byte[] clave, byte[] nonce, byte[] cifrado,
            byte[] cabecera) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(clave, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce));
        cipher.updateAAD(cabecera);
        return cipher.doFinal(cifrado); // Falla si hay manipulacion o clave incorrecta.
    }

    private static byte[] crearCabecera(PublicKey publica, int pn, int n)
            throws IOException {
        byte[] clave = publica.getEncoded();
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        DataOutputStream datos = new DataOutputStream(salida);
        datos.writeInt(clave.length);
        datos.write(clave);
        datos.writeInt(pn);
        datos.writeInt(n);
        datos.flush();
        return salida.toByteArray();
    }

    private static Cabecera leerCabecera(byte[] cabecera)
            throws IOException, GeneralSecurityException {
        DataInputStream datos = new DataInputStream(new ByteArrayInputStream(cabecera));
        int longitud = datos.readInt();
        if (longitud < 1 || longitud > MAX_PUBLIC_KEY_BYTES || longitud + 12 != cabecera.length) {
            throw new IOException("Longitud de clave publica invalida");
        }
        byte[] clave = new byte[longitud];
        datos.readFully(clave);
        int pn = datos.readInt();
        int n = datos.readInt();
        if (pn < 0 || n < 0) {
            throw new IOException("Contadores invalidos");
        }
        return new Cabecera(importarPublica(clave), n);
    }

    private static class ResultadoRaiz {
        final byte[] raiz;
        final byte[] cadena;
        ResultadoRaiz(byte[] raiz, byte[] cadena) {
            this.raiz = raiz;
            this.cadena = cadena;
        }
    }

    private static class ResultadoCadena {
        final byte[] siguiente;
        final byte[] mensaje;
        ResultadoCadena(byte[] siguiente, byte[] mensaje) {
            this.siguiente = siguiente;
            this.mensaje = mensaje;
        }
    }

    private static class Cabecera {
        final PublicKey publica;
        final int numero;
        Cabecera(PublicKey publica, int numero) {
            this.publica = publica;
            this.numero = numero;
        }
    }
}
