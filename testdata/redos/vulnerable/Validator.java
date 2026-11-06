import java.util.regex.Pattern;

class Validator {
    static Pattern TOKEN = Pattern.compile("^(\\w+)+$");

    static boolean isValidToken(String value) {
        return TOKEN.matcher(value).matches();
    }
}
