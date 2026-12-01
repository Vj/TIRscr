import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Statement;
import javax.xml.parsers.DocumentBuilderFactory;

public class VulnApp {
    public void query(Statement stmt, String user) throws Exception {
        stmt.executeQuery("SELECT * FROM accounts WHERE owner = '" + user + "'");
    }
    public void runTool(String arg) throws Exception {
        Runtime.getRuntime().exec("cmd /c dir " + arg);
    }
    public Object deserialize(java.io.InputStream is) throws Exception {
        return new ObjectInputStream(is).readObject();
    }
    public void parseXml() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder();
    }
    public byte[] weakDigest(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data);
    }
}