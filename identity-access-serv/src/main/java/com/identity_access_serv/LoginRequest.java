package com.identity_access_serv;


import jakarta.validation.constraints.NotBlank;

public record LoginRequest(

    @NotBlank
    String username,

    @NotBlank
    String password

) {}