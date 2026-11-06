import java.util.regex.Pattern;

class Validator {
    static Pattern TOKEN = Pattern.compile("^a{1,50}$");

    static boolean isValidToken(String value) {
        return TOKEN.matcher(value).matches();
    }
}
