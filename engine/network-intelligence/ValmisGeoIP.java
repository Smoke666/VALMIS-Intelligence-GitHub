import com.maxmind.db.Reader;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ValmisGeoIP {

    static Object field(Object value, String... path) {
        for (String key : path) {
            if (!(value instanceof Map<?, ?> map)) {
                return null;
            }
            value = map.get(key);
        }
        return value;
    }

    static String json(Object value) {
        if (value == null) return "null";
        if (value instanceof Number) return value.toString();

        String s = value.toString();
        StringBuilder out = new StringBuilder("\"");

        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);

            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 32) {
                out.append(String.format("\\u%04x", (int)c));
            } else {
                out.append(c);
            }
        }

        return out.append('"').toString();
    }

    static String lookup(
        String ip,
        Reader country,
        Reader city,
        Reader asn
    ) throws Exception {

        // Adresse numerique uniquement : aucun DNS.
        InetAddress address = InetAddress.ofLiteral(ip);

        Map<?, ?> c = country.get(address, Map.class);
        Map<?, ?> g = city.get(address, Map.class);
        Map<?, ?> a = asn.get(address, Map.class);

        return "{"
            + "\"ip\":" + json(ip)
            + ",\"country\":" + json(
                field(c, "country", "iso_code"))
            + ",\"country_name\":" + json(
                field(c, "country", "names", "en"))
            + ",\"city\":" + json(
                field(g, "city", "names", "en"))
            + ",\"latitude\":" + json(
                field(g, "location", "latitude"))
            + ",\"longitude\":" + json(
                field(g, "location", "longitude"))
            + ",\"asn\":" + json(
                field(a, "autonomous_system_number"))
            + ",\"organization\":" + json(
                field(a, "autonomous_system_organization"))
            + "}";
    }

    public static void main(String[] args) throws Exception {

        if (args.length != 1) {
            throw new IllegalArgumentException(
                "GeoIP directory required");
        }

        File dir = new File(args[0]);

        try (
            Reader country = new Reader(
                new File(dir, "GeoLite2-Country.mmdb"));
            Reader city = new Reader(
                new File(dir, "GeoLite2-City.mmdb"));
            Reader asn = new Reader(
                new File(dir, "GeoLite2-ASN.mmdb"));
            BufferedReader input = new BufferedReader(
                new InputStreamReader(
                    System.in, StandardCharsets.UTF_8))
        ) {

            String line;

            while ((line = input.readLine()) != null) {
                String ip = line.trim();

                if (ip.isEmpty()) continue;

                try {
                    System.out.println(
                        lookup(ip, country, city, asn));
                } catch (Exception e) {
                    System.out.println(
                        "{\"ip\":" + json(ip)
                        + ",\"error\":"
                        + json(e.getClass().getSimpleName())
                        + "}");
                }

                System.out.flush();
            }
        }
    }
}
