package Client;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Scanner;
import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttException;

public class ServerSender implements Runnable {
    private MqttClient mqtt;
    private String canalSalida;
    private ServerReceiver sr;
    private boolean active;

    public ServerSender(MqttClient mqtt, String canalSalida, ServerReceiver sr) {
        this.mqtt = mqtt;
        this.canalSalida = canalSalida;
        this.sr = sr;
        active = true;
    }

    public void stop() {
        active = false;
    }

    @Override
    public void run() {
        Scanner scanner = new Scanner(System.in);
        try {
            // Ambos pueden escribir primero, pero solo cuando ya se han
            // intercambiado las claves publicas necesarias para empezar.
            if (!sr.estaPreparado()) {
                System.out.println("Esperando al otro participante...");
                sr.esperarPreparacion();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        while (active) {
            // El texto "mensaje:" solo indica donde escribir; al enviar
            // sustituimos la linea tecleada por "yo: <texto>".
            System.out.print("mensaje: ");
            if (!scanner.hasNextLine()) {
                break;
            }
            String mensaje = scanner.nextLine();
            if (mensaje.equals("#salir")) {
                Cliente.shutDown();
                break;
            }
            try {
                byte[] cifrado = sr.getRatchet().cifrar(mensaje);
                mqtt.publish(canalSalida,
                        ServerReceiver.empaquetar(ServerReceiver.MENSAJE_CIFRADO, cifrado),
                        1, false);
                // Windows Terminal: subir una linea y borrarla para que no quede
                // "mensaje: hola" duplicado. Se deja solo "yo: hola".
                System.out.print("\u001B[1A\r\u001B[2K");
                System.out.println("yo: " + mensaje);
            } catch (MqttException | GeneralSecurityException | IOException e) {
                System.out.println("No se pudo enviar el mensaje: " + e.getMessage());
                Cliente.shutDown();
                break;
            }
        }
    }
}
