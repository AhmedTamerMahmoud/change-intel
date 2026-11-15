import javax.servlet.http.HttpServletRequest;

public class Task {
    void old(HttpServletRequest request) throws Exception {
        Runtime.getRuntime().exec(request.getParameter("old")); // old vulnerable line
    }
}
