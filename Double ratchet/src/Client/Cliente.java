package Client;

import java.security.GeneralSecurityException;
import java.util.concurrent.TimeUnit;
import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttException;

public class Cliente {
    private static String dirDestino;
    private static ServerReceiver sr;
    private static ServerSender ss;
    private static MqttClient mqtt;

    // Ambos clientes utilizan el mismo par de canales.
    private static final String NOMBRE = "practica4.ejemplo.20261022";

    public static void main(String[] args) throws MqttException, GeneralSecurityException,
            InterruptedException {
        if (args.length != 3 || args[1].isBlank() || args[2].isBlank()
                || args[1].equalsIgnoreCase(args[2])) {
            System.out.println("Uso: java Client.Cliente <direccion_broker> <tu_nombre> <nombre_del_otro>");
            System.out.println("Los dos nombres deben ser diferentes.");
        } else {
            dirDestino = args[0];
            Cliente cliente = new Cliente(args[1], args[2]);
        }
    }

    public Cliente(String nick, String otroNombre) throws MqttException, GeneralSecurityException,
            InterruptedException {
        // Elegimos internamente A/B por orden alfabetico de los nombres.
        // Ambos clientes llegan al mismo resultado, sin pedir el rol al usuario.
        boolean esA = nick.compareToIgnoreCase(otroNombre) < 0;
        String canalSalida = NOMBRE + (esA ? ".out" : ".in");
        String canalEntrada = NOMBRE + (esA ? ".in" : ".out");

        mqtt = new MqttClient(dirDestino, MqttClient.generateClientId());
        mqtt.connect();
        System.out.println("Conectado a " + dirDestino + " como " + nick);

        sr = new ServerReceiver(mqtt, canalSalida, esA, otroNombre);
        mqtt.subscribe(canalEntrada, 1, sr);

        // A solicita la clave publica de B hasta recibirla. Si A se inicia
        // primero, la solicitud se repite hasta que B se conecte.
        // Es un intercambio de control, no un mensaje escrito por el usuario.
        if (esA) {
            System.out.println("Esperando la clave publica de " + otroNombre + "...");
            while (!sr.estaPreparado()) {
                mqtt.publish(canalSalida, new byte[] { ServerReceiver.SOLICITUD_CLAVE }, 1, false);
                sr.esperarPreparacion(1, TimeUnit.SECONDS);
            }
        }

        ss = new ServerSender(mqtt, canalSalida, sr);
        run();
    }

    private void run() {
        Thread thrd = new Thread(ss);
        thrd.start();
    }

    public static void shutDown() {
        System.out.println("Cerrando cliente");
        ss.stop();
        try {
            mqtt.disconnect();
            mqtt.close();
        } catch (MqttException e) {
            System.out.println("Error al desconectar: " + e.getMessage());
        }
    }
}
