<?php 
namespace App\Actions\Fortify;

use Laravel\Fortify\Http\Requests\LoginRequest;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;


class AuthenticateUser
{
    public function __invoke(LoginRequest $request)
    {
        //Recupera i dati di cui ha bisogno
        $credentials = $request->only('email','password');

        //Fa una query sul modello User "cerca per email";  
        $user = \App\Models\User::where('email', $credentials['email'])->first();

        //Se trova utente, continua con l'operazione Salt&Pepper (Cacio e pepe per gli amici)
        if($user) 
            {
                //Pepper lo recuperiamo da Config/App/app.pepper(.env)
                $pepper = config('app.pepper');

                //Concatenazione Salt&Pepper
                $passwordWithSaltPepper = $credentials['password'] . $user->salt . $pepper;

                //Controllo sull'hash
                if(Hash::check($passwordWithSaltPepper, $user->password))
                    {
                        Auth::login($user);
                        return $user;
                    }
            }
        return null; //Restituisce null se l'autenticazione fallisce 
    }
}