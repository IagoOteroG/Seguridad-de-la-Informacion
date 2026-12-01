import Client.DoubleRatchet;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Comprobacion local de Double Ratchet de la practica.
 * No usa MQTT y NO modifica DoubleRatchet.java.
 * Lee campos internos mediante reflexion SOLO para realizar las pruebas.
 */
public class ComprobarRatchet {

    public static void main(String[] args) throws Exception {
        System.out.println("=== COMPROBACION DE RENOVACION DE CLAVES ===");
        System.out.println("Prueba local, sin conectarse a MQTT.\n");

        DoubleRatchet bob = DoubleRatchet.iniciarBob();
        DoubleRatchet alice = DoubleRatchet.iniciarAlice(bob.getClavePublica());

        byte[] ckA0 = copiarClave(alice, "claveEnvio");
        byte[] mk1 = claveDeMensaje(ckA0);
        byte[] dhBob0 = bob.getClavePublica();
        byte[] rkBob0 = copiarClave(bob, "rootKey");

        // Primer mensaje: actualiza la cadena de Alice. Bob, al recibirlo,
        // descubre la nueva clave publica de Alice y realiza el paso DH.
        byte[] paquete1 = alice.cifrar("Mensaje 1");
        byte[] ckA1 = copiarClave(alice, "claveEnvio");
        byte[] mk2 = claveDeMensaje(ckA1);
        comprobar(!Arrays.equals(ckA0, ckA1), "La clave de cadena de envio cambia tras el mensaje 1");
        comprobar(!Arrays.equals(mk1, mk2), "El mensaje 1 y el mensaje 2 usan claves AES distintas");
        comprobar("Mensaje 1".equals(bob.descifrar(paquete1)), "Bob descifra el mensaje 1");

        byte[] dhBob1 = bob.getClavePublica();
        comprobar(!Arrays.equals(dhBob0, dhBob1), "Bob renueva su par Diffie-Hellman al recibir la nueva clave publica");
        comprobar(!Arrays.equals(rkBob0, copiarClave(bob, "rootKey")), "Bob actualiza su RootKey mediante HKDF");
        System.out.println("   Clave publica DH de Bob: " + huella(dhBob0) + " -> " + huella(dhBob1));
        System.out.println();

        // Segundo mensaje seguido: otra clave de mensaje, pero SIN un nuevo paso DH.
        byte[] paquete2 = alice.cifrar("Mensaje 2");
        comprobar(!Arrays.equals(ckA1, copiarClave(alice, "claveEnvio")),
                "La cadena de envio vuelve a avanzar con el mensaje 2");
        comprobar("Mensaje 2".equals(bob.descifrar(paquete2)), "Bob descifra el mensaje 2");
        comprobar(Arrays.equals(dhBob1, bob.getClavePublica()),
                "Bob no renueva DH innecesariamente si la clave publica recibida sigue siendo la misma");
        System.out.println();

        // Bob responde: Alice recibe la nueva clave publica de Bob y renueva DH.
        byte[] dhAlice0 = alice.getClavePublica();
        byte[] rkAlice0 = copiarClave(alice, "rootKey");
        byte[] respuesta = bob.cifrar("Respuesta de Bob");
        comprobar("Respuesta de Bob".equals(alice.descifrar(respuesta)), "Alice descifra la respuesta de Bob");
        byte[] dhAlice1 = alice.getClavePublica();
        comprobar(!Arrays.equals(dhAlice0, dhAlice1), "Alice renueva su par Diffie-Hellman al recibir la respuesta");
        comprobar(!Arrays.equals(rkAlice0, copiarClave(alice, "rootKey")),
                "Alice actualiza su RootKey mediante HKDF");
        System.out.println("   Clave publica DH de Alice: " + huella(dhAlice0) + " -> " + huella(dhAlice1));
        System.out.println();

        // La siguiente respuesta de Alice debe poder descifrarse con las claves renovadas.
        byte[] siguiente = alice.cifrar("Mensaje tras renovar DH");
        comprobar("Mensaje tras renovar DH".equals(bob.descifrar(siguiente)),
                "Bob descifra un mensaje despues de la renovacion de Alice");
        System.out.println();

        // Comprobamos por separado que Bob tambien puede enviar el primer mensaje.
        DoubleRatchet bob2 = DoubleRatchet.iniciarBob();
        DoubleRatchet alice2 = DoubleRatchet.iniciarAlice(bob2.getClavePublica());
        comprobar("Bob empieza".equals(alice2.descifrar(bob2.cifrar("Bob empieza"))),
                "Bob tambien puede enviar el primer mensaje");

        System.out.println("\nRESULTADO: TODAS LAS COMPROBACIONES HAN PASADO.");
    }

    // Reflection (reflexion): permite LEER los campos privados para esta prueba.
    // Copiamos los bytes para poder compararlos despues de actualizar el estado.
    private static byte[] copiarClave(DoubleRatchet ratchet, String nombre) throws Exception {
        Field campo = DoubleRatchet.class.getDeclaredField(nombre);
        campo.setAccessible(true);
        byte[] valor = (byte[]) campo.get(ratchet);
        return valor == null ? null : valor.clone();
    }

    // La practica obtiene la Message Key de una Chain Key mediante HMAC-SHA256.
    // Reproducimos solo esa operacion para comprobar que dos mensajes tienen MK distintas.
    private static byte[] claveDeMensaje(byte[] ck) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(ck, "HmacSHA256"));
        return Arrays.copyOf(mac.doFinal(new byte[] { 0x01 }), 16);
    }

    // Huella de una clave PUBLICA: solo para mostrar de forma breve que ha cambiado.
    // Nunca imprimimos las claves privadas, la RootKey ni las claves de mensaje.
    private static String huella(byte[] datos) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(datos);
        return HexFormat.of().formatHex(Arrays.copyOf(hash, 6));
    }

    private static void comprobar(boolean condicion, String descripcion) {
        if (!condicion) {
            throw new IllegalStateException("ERROR: " + descripcion);
        }
        System.out.println("[OK] " + descripcion);
    }
}
