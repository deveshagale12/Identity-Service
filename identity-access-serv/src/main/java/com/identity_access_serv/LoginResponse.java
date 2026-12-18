package com.identity_access_serv;


public record LoginResponse(

    String accessToken,

    String tokenType,

    long expiresIn

) {}