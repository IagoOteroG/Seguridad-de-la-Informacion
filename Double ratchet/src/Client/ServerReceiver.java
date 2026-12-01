package Client;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.eclipse.paho.client.mqttv3.IMqttMessageListener;
import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttException;
import org.eclipse.paho.client.mqttv3.MqttMessage;

public class ServerReceiver implements IMqttMessageListener {
    // Un byte identifica si el paquete MQTT es de control o un mensaje cifrado.
    static final byte SOLICITUD_CLAVE = 1;
    static final byte CLAVE_PUBLICA = 2;
    static final byte LISTO = 3;
    static final byte MENSAJE_CIFRADO = 4;

    private final MqttClient mqtt;
    private final String canalSalida;
    private final boolean esA;
    private final String otroNombre;
    private final CountDownLatch preparado = new CountDownLatch(1);
    private volatile DoubleRatchet ratchet;
    private volatile boolean inicializando = false;

    public ServerReceiver(MqttClient mqtt, String canalSalida, boolean esA, String otroNombre)
            throws GeneralSecurityException {
        this.mqtt = mqtt;
        this.canalSalida = canalSalida;
        this.esA = esA;
        this.otroNombre = otroNombre;
        // Bob puede cifrar antes de recibir mensajes de Alicia.
        if (!esA) {
            ratchet = DoubleRatchet.iniciarBob();
        }
    }

    public boolean estaPreparado() {
        return preparado.getCount() == 0;
    }

    public boolean esperarPreparacion(long tiempo, TimeUnit unidad) throws InterruptedException {
        return preparado.await(tiempo, unidad);
    }

    public void esperarPreparacion() throws InterruptedException {
        preparado.await();
    }

    public DoubleRatchet getRatchet() {
        return ratchet;
    }

    // La primera posicion se reserva para el tipo de paquete.
    static byte[] empaquetar(byte tipo, byte[] contenido) {
        byte[] paquete = new byte[contenido.length + 1];
        paquete[0] = tipo;
        System.arraycopy(contenido, 0, paquete, 1, contenido.length);
        return paquete;
    }

    @Override
    public void messageArrived(String topic, MqttMessage mensaje) {
        byte[] paquete = mensaje.getPayload();
        if (paquete.length == 0) {
            return;
        }
        try {
            switch (paquete[0]) {
                case SOLICITUD_CLAVE:
                    if (!esA && !estaPreparado()) {
                        // Enviar desde otro hilo para no bloquear la recepción MQTT.
                        new Thread(() -> {
                            try {
                                mqtt.publish(canalSalida,
                                        empaquetar(CLAVE_PUBLICA, ratchet.getClavePublica()), 1, false);
                            } catch (MqttException e) {
                                System.out.println("Error enviando clave publica: " + e.getMessage());
                            }
                        }).start();
                    }
                    break;
                case CLAVE_PUBLICA:
                    if (esA && !estaPreparado() && !inicializando) {
                        inicializando = true;
                        byte[] publicaBob = Arrays.copyOfRange(paquete, 1, paquete.length);
                        ratchet = DoubleRatchet.iniciarAlice(publicaBob);
                        // No publicar desde el callback: la biblioteca puede bloquearse.
                        new Thread(() -> {
                            try {
                                mqtt.publish(canalSalida, new byte[] { LISTO }, 1, false);
                                preparado.countDown();
                                System.out.println("Claves inicializadas. Ya puedes enviar y recibir.");
                            } catch (MqttException e) {
                                inicializando = false;
                                System.out.println("Error enviando confirmacion: " + e.getMessage());
                            }
                        }).start();
                    }
                    break;
                case LISTO:
                    if (!esA && !estaPreparado()) {
                        preparado.countDown();
                        System.out.println("Claves inicializadas. Ya puedes enviar y recibir.");
                    }
                    break;
                case MENSAJE_CIFRADO:
                    if (estaPreparado()) {
                        byte[] cifrado = Arrays.copyOfRange(paquete, 1, paquete.length);
                        String texto = ratchet.descifrar(cifrado);
                        // Mostrar el mensaje recibido y restaurar el indicador
                        // para escribir. No debe decir "yo:" antes de teclear.
                        System.out.print("\r\u001B[2K" + otroNombre + ": " + texto
                                + System.lineSeparator() + "mensaje: ");
                    }
                    break;
                default:
                    // Ignorar paquetes ajenos a este protocolo.
                    break;
            }
        } catch (GeneralSecurityException | IOException e) {
            System.out.println("No se pudo procesar el paquete: " + e.getMessage());
        }
    }
}
