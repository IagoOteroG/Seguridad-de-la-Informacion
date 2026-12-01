package Server;
import java.net.ServerSocket;
import java.net.Socket;

public class Servidor {
	

	// Solo pueden estar conectados dos clientes a la vez.
	private static ClienteConectado cliente1;
	private static ClienteConectado cliente2;

	public static synchronized boolean addCliente(ClienteConectado cliente) {
		if (cliente1 == null) {
			cliente1 = cliente;
		} else if (cliente2 == null) {
			cliente2 = cliente;
		} else {
			return false;
		}

		// Cuando hay dos personas, pueden hablar entre ellas directamente.
		if (cliente1 != null && cliente2 != null) {
			cliente1.setChat(cliente2.getId());
			cliente2.setChat(cliente1.getId());
		}
		return true;
	}

	public static synchronized void deleteClienteById(Long id) {
		if (cliente1 != null && cliente1.getId().equals(id)) {
			cliente1 = null;
		}
		if (cliente2 != null && cliente2.getId().equals(id)) {
			cliente2 = null;
		}
	}

	public static synchronized int getNumConectados() {
		return (cliente1 == null ? 0 : 1) + (cliente2 == null ? 0 : 1);
	}

	public static synchronized String getNombres() {
		String nombres = "";
		if (cliente1 != null) nombres += cliente1.getNick() + "\n";
		if (cliente2 != null) nombres += cliente2.getNick() + "\n";
		return nombres;
	}

	public static synchronized long getIdByNick(String nick) {
		if (cliente1 != null && cliente1.getNick().equalsIgnoreCase(nick)) return cliente1.getId();
		if (cliente2 != null && cliente2.getNick().equalsIgnoreCase(nick)) return cliente2.getId();
		return -1;
	}

	public static synchronized int getPosicionById(Long id) {
		if (cliente1 != null && cliente1.getId().equals(id)) return 0;
		if (cliente2 != null && cliente2.getId().equals(id)) return 1;
		return -1;
	}

	public static synchronized boolean enviarMensaje(Long id, String mensaje) {
		ClienteConectado destinatario = null;
		if (cliente1 != null && cliente1.getId().equals(id)) destinatario = cliente1;
		if (cliente2 != null && cliente2.getId().equals(id)) destinatario = cliente2;
		if (destinatario == null) return false;
		try {
			destinatario.enviarRespuesta(">" + destinatario.getNick() + " :" + mensaje);
			return true;
		} catch (Exception e) {
			return false;
		}
	}

	public Servidor() {
		try
        {
			
            ServerSocket socketServidor = new ServerSocket(ConstantesServidor.PUERTO);
            System.out.println("Iniciando...");
            while (true)
            {
            	
                Socket cliente = socketServidor.accept();
                ClienteConectado nuevoCliente = new ClienteConectado(cliente);
                Thread thrd = new Thread(nuevoCliente);
                thrd.start();
               
                
                
            }
        } catch (Exception e)
        {
            e.printStackTrace();
        }
    }
	

	public static void main(String[] args) {
		 new Servidor();
	}

}