package com.rental.app.controller;

import com.rental.app.dto.LoginRequest;
import com.rental.app.model.User;
import com.rental.app.service.JwtService;
import com.rental.app.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class Usercontroller {

    private final JwtService jwtService;
    private final UserService userService;
    @Autowired
    private PasswordEncoder passwordEncoder;


    @PostMapping("/register")
    public User register(@RequestBody User user) {
        return  userService.register(user);

    }

    @GetMapping("/{email}")
    public User getUser(@PathVariable String email) {
        return userService.getByEmail(email);
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestBody LoginRequest request) {

        User user = userService.getByEmail(request.getEmail());

        if (user == null) {
            throw new RuntimeException("User not found");
        }

        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new RuntimeException("Wrong password");
        }
        System.out.println(jwtService);
        String token = jwtService.generateToken(user.getEmail());

        return Map.of("token", token);


    }

}