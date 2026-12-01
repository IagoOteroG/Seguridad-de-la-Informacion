import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import org.eclipse.paho.client.mqttv3.MqttClient;

/**
 * Herramienta temporal para comprobar los datos que ve el broker MQTT.
 * No forma parte de Jchat ni realiza descifrado.
 */
public class ObservadorMQTT {
    private static final String BROKER = "tcp://test.mosquitto.org:1883";
    private static final String NOMBRE = "practica4.ejemplo.20261022";
    private static final byte[] TEXTO_PRUEBA =
            "PRUEBA-CIFRADO-12345".getBytes(StandardCharsets.UTF_8);

    public static void main(String[] args) throws Exception {
        MqttClient observador = new MqttClient(BROKER, MqttClient.generateClientId());
        observador.connect();
        System.out.println("Observando MQTT en " + BROKER);
        System.out.println("Canales: " + NOMBRE + ".in y " + NOMBRE + ".out");
        System.out.println("Envia PRUEBA-CIFRADO-12345 desde Alice o Bob. Pulsa Ctrl+C para terminar.\n");

        for (String canal : new String[] { NOMBRE + ".in", NOMBRE + ".out" }) {
            observador.subscribe(canal, 1, (topic, mensaje) -> {
                byte[] datos = mensaje.getPayload();
                if (datos.length == 0) return;
                int tipo = datos[0] & 0xFF;
                if (tipo != 4) {
                    System.out.println("[" + topic + "] Paquete de inicializacion (tipo "
                            + tipo + ", no es un mensaje del chat)");
                    return;
                }
                System.out.println("\n[" + topic + "] Mensaje del chat (tipo 4)");
                System.out.println("Bytes recibidos: " + datos.length);
                System.out.println("Contenido hexadecimal: " + HexFormat.of().formatHex(datos));
                System.out.println("¿Contiene el texto original PRUEBA-CIFRADO-12345? "
                        + (contiene(datos, TEXTO_PRUEBA) ? "SI" : "NO"));
            });
        }
        new CountDownLatch(1).await();
    }

    private static boolean contiene(byte[] datos, byte[] buscado) {
        for (int i = 0; i <= datos.length - buscado.length; i++) {
            if (Arrays.equals(datos, i, i + buscado.length,
                    buscado, 0, buscado.length)) return true;
        }
        return false;
    }
}
